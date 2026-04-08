# TriageX — Technical Documentation

This document covers the internal architecture, extraction algorithms, and design decisions behind TriageX.

---

## Architecture

TriageX is a single PowerShell script (`TriageX.ps1`) structured as a collection of functions with a central state store:

```
$script:Report          # ordered hashtable — all collected data
$script:Hits            # list of keyword match objects
$script:KWList          # list of search keywords
$script:SelectedDrives  # drives chosen for search
$script:ExcludePaths    # paths excluded from search
$script:ModuleTimings   # per-module timing records
$script:RunStart        # overall collection start time
```

### Function Groups

```
Setup:
  Initialize-TriageX      Interactive setup wizard
  Write-Banner            Console banner

Collection Modules:
  Get-SystemInfo          Module 1
  Invoke-KeywordSearch    Module 2 (main search engine)
  Get-USBHistory          Module 3
  Get-RDPHistory          Module 4
  Get-BrowserHistory      Module 5
  Get-NetworkArtifacts    Module 6
  Get-RecentActivity      Module 7
  Get-SystemArtifacts     Module 8 (includes deleted/uninstalled)
  Get-EventLogAnalysis    Module 9

File Readers:
  Read-PlainText          .txt/.log/.csv etc (multi-encoding)
  Read-DocxText           .docx/.odt
  Read-XlsxText           .xlsx/.ods
  Read-PptxText           .pptx/.odp
  Read-PdfText            .pdf (pure PS, no deps)
  Read-ImageOCR           .png/.jpg/.bmp etc (Windows OCR)

Search Helpers:
  Test-AnyKeyword         Check text against all keywords (with normalization)
  Get-MatchContext        Extract surrounding text for a match
  Add-Hit                 Add a match to $script:Hits

Profiling:
  Get-UserProfile         Score 10 user categories

Reporting:
  New-HTMLReport          Build full HTML report
  ConvertTo-HTMLTable     Convert any PS object array to filterable HTML table

Timing:
  Start-ModuleTiming      Record module start time
  Stop-ModuleTiming       Record module end time

Entry Point:
  Invoke-TriageX          Main function (menu loop)
  Show-Menu               Interactive menu
```

---

## PDF Extraction Engine

### The Problem

Modern PDFs are complex: text is split across multiple compressed streams, encoded using font-specific glyph IDs mapped via ToUnicode CMaps, and spaced by PDF kerning operators that produce character-by-character spacing.

### Stream Types Handled

| Type | Detection | Handling |
|---|---|---|
| FlateDecode (zlib) | First byte `0x78` | `DeflateStream` with 2-byte header skip |
| Uncompressed | Any other first byte | Read raw as Latin-1 |
| CMap (ToUnicode) | Contains `begincmap` | Parsed for `beginbfchar` / `beginbfrange` |

### Text Extraction Pipeline

```
1. Read all PDF bytes as Latin-1 (byte-preserving encoding)

2. Locate ALL stream markers (compressed + uncompressed)
   For each stream:
   - Add raw Latin-1 text (catches uncompressed content and CMaps)
   - Try zlib decompression with 2-byte header skip
   - Add decompressed text

3. Parse ToUnicode CMaps from any stream containing 'begincmap'
   - beginbfchar: direct glyph-to-unicode mapping
   - beginbfrange: range mapping with linear offset

4. For each stream with TJ/Tj operators:
   a. TJ array [ <hex> -kern <hex> ] TJ
      - Extract hex strings, decode using CMap
      - For hex strings not in CMap: try UTF-16BE fallback
      - Extract literal (text) strings from same TJ array
   b. Simple Tj: (text) Tj
      - Extract printable ASCII
   c. Raw ASCII chunks as final fallback

5. Pre-normalize: collapse multiple spaces/tabs to single space

6. CamelCase splitting:
   - ([a-z])([A-Z]) → insert space ("MonthlyReport" → "Monthly Report")
   - ([A-Za-z])(\d) → insert space ("1Dec" → "1 Dec")
   - (\d)([A-Za-z]) → insert space ("31Dec" → "31 Dec", "1991pcs" → "1991 pcs")

7. De-kerning (15 passes):
   - Remove single spaces between alphanumeric characters
   - "M i s w a k" → "Miswak"

8. Return: rawText + "\n" + camelSplit + "\n" + dekerned
   All three variants are concatenated and searched
```

### Why Three Return Variants?

| Variant | Handles |
|---|---|
| Raw normalized | Phrases already spaced correctly |
| CamelCase split | Phrases merged by PDF font rendering ("MonthlyReport") |
| Dekerned | Individual characters separated by kerning ("M i s w a k") |

---

## DOCX/XLSX/PPTX Extraction

### Why Not XML DOM?

The standard approach (`Add-Type -AssemblyName WindowsBase; [IO.Packaging.Package]`) uses the PowerShell XML DOM. It has a critical bug for XLSX:

```powershell
# In XML DOM:
$si.t          # For <t>Friday</t> → returns string "Friday"
$si.t.'#text'  # For <t>Friday</t> → returns $null  (NOT "Friday"!)
$si.t.'#text'  # For <t xml:space="preserve">Time </t> → returns "Time "
```

So `if ($si.t.'#text') { ... }` silently skips all plain `<t>` nodes — which is most of the data.

### The ZipFile + Regex Approach

```powershell
# Open as ZIP (all Office formats are ZIP archives)
$zip = [IO.Compression.ZipFile]::OpenRead($Path)

# Read target XML files directly
$rdr = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
$xml = $rdr.ReadToEnd()

# Extract ALL <t> nodes with a single regex (no DOM needed)
[regex]::Matches($xml, '<t(?:[^>]*)>([^<]+)</t>')
# Matches: <t>Friday</t>  AND  <t xml:space="preserve">Time </t>
```

### DOCX Cross-Cell Phrase Matching

Problem: "Cognyte" in cell 1 and "provides advanced" in cell 2 produces:

```
joined: "Cognyte  provides advanced"  ← double space
search: "Cognyte provides advanced"   ← single space → NO MATCH
```

Fix: insert space at paragraph/cell/row breaks before extraction:

```powershell
$xmlSpaced = [regex]::Replace($xml, '</w:(p|tc|tr)>', ' ')
```

Then normalize all whitespace before returning:

```powershell
[regex]::Replace($sb.ToString(), '[\s]+', ' ').Trim()
```

---

## Keyword Matching

### Normalization Chain

Every piece of extracted text goes through this chain before comparison:

```
ExtractedText
  → [regex]::Replace(text, '[ \t]{2,}', ' ')   # collapse 2+ spaces to 1
  → .IndexOf(keyword, OrdinalIgnoreCase)         # Unicode-aware case-insensitive
  → If match: Get-MatchContext(normText, kw)     # find surrounding text
```

`OrdinalIgnoreCase` is correct for Unicode because it uses ordinal (byte-by-byte) comparison on Unicode code points — this works for all scripts including Bengali, Arabic, Hebrew, CJK, etc.

### Why Not `-match` (Regex)?

- Bengali text contains characters that are special in regex (`।` U+0964, `॥` U+0965) — this causes regex errors
- Regex is 5-10x slower than `IndexOf` for plain string matching
- `[regex]::Escape()` on Bengali strings works but adds overhead

### GetMatchContext with Flatline Fallback

```powershell
function Get-MatchContext {
    # 1. Normalize the content
    $normContent = [regex]::Replace($Content, '[ \t]{2,}', ' ')

    # 2. Try to find matching lines (works for multi-line docs)
    $matched = $normContent -split "`n" | Where-Object {
        $_.IndexOf($Keyword, OrdinalIgnoreCase) -ge 0
    }

    # 3. Fallback: flatten entire doc and show ±60 char window
    if (-not $matched) {
        $flat = [regex]::Replace($normContent, '[\r\n]+', ' ')
        $idx = $flat.IndexOf($Keyword, OrdinalIgnoreCase)
        if ($idx -ge 0) {
            $matched = @($flat.Substring([Math]::Max(0, $idx-60),
                                         [Math]::Min(180, $flat.Length-$idx)))
        }
    }
}
```

---

## USB History

### Registry Sources

- `HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR` — current devices
- `HKLM:\SYSTEM\ControlSet001\Enum\USBSTOR` — historical (survives reboots)
- `HKLM:\SYSTEM\ControlSet002\Enum\USBSTOR` — additional historical set

All ControlSets are scanned and deduplicated by serial number.

### FILETIME Decoding

Registry property `{83da6326-97a6-4088-9453-a1923f573b29}`:
- `0065` = FirstInstall (FILETIME bytes)
- `0066` = LastArrival (FILETIME bytes)  
- `0067` = LastRemoval (FILETIME bytes)

```powershell
function Convert-FileTime {
    param($val)
    $bytes = $val  # byte[] from registry
    $ft = [BitConverter]::ToInt64($bytes, 0)
    [DateTime]::FromFileTimeUtc($ft).ToString('yyyy-MM-dd HH:mm:ss UTC')
}
```

FILETIME is a 64-bit integer representing 100-nanosecond intervals since January 1, 1601 UTC.

---

## Recycle Bin Parser

### $I File Format

Each deleted file in the Recycle Bin has a metadata file named `$I<random>` with this binary structure:

```
Offset  Size  Field
0       8     Version (always 2 for Vista+)
8       8     Original file size (int64, bytes)
16      8     Delete timestamp (FILETIME, int64)
24      4     Original path length (char count, int32)
28      var   Original path (UTF-16 LE, null-terminated)
```

```powershell
$bytes   = [IO.File]::ReadAllBytes($iFile)
$ft      = [BitConverter]::ToInt64($bytes, 16)
$sz      = [BitConverter]::ToInt64($bytes, 8)
$dt      = [DateTime]::FromFileTime($ft)
$origPath = [Text.Encoding]::Unicode.GetString($bytes[28..($bytes.Length-1)]).TrimEnd([char]0)
```

The corresponding `$R<same-suffix>` file contains the actual deleted file data.

---

## User Profiling Algorithm

### Scoring

```powershell
$scores = @{
    Accountant     = 0
    Developer      = 0
    IT_Pro         = 0
    Student        = 0
    Gamer          = 0
    Designer       = 0
    Business_Exec  = 0
    Cyber_Criminal = 0
    Spy            = 0
    General_User   = 10   # baseline
}
```

Each indicator adds points based on confidence:
- High-confidence (unique to one profile): 30-40 pts
- Medium-confidence: 15-25 pts
- Low-confidence (common across profiles): 5-15 pts

### Signals

| Signal Source | Fields Checked |
|---|---|
| Installed software | DisplayName, Publisher |
| Prefetch | Executable name (program was actually run) |
| Browser URLs | Domain patterns, search terms |
| Running processes | Process names |
| Recent files | File extensions |
| Logon events | Hour of day (unusual = 0-6am or 10pm+) |
| Network connections | Internal subnets, connection count |
| MUI Cache | Executable paths |

---

## HTML Report Generator

### Table Generation

Each table in the report is generated by `ConvertTo-HTMLTable`:

1. Assigns a unique ID (`tbl1`, `tbl2`, ...)
2. Creates a filter `<input>` linked to the table by ID
3. Generates thead from property names
4. Generates tbody from object values with `HtmlEncode` for safety
5. Shows row count with live-update counter

### Filter JavaScript

```javascript
function filterTable(input) {
    var terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    var rows  = table.querySelectorAll('tbody tr');
    rows.forEach(function(row) {
        var text = row.textContent.toLowerCase();
        var show = terms.every(function(t) { return text.indexOf(t) !== -1; });
        row.classList.toggle('hidden', !show);
    });
    // Update visible count
}
```

Multi-word filter: all terms must match (AND logic). Each word is searched independently in the row text.

### Sort JavaScript

```javascript
th.addEventListener('click', function() {
    var asc = th.dataset.sort !== 'asc';
    rows.sort(function(a, b) {
        return asc
            ? a.cells[idx].textContent.localeCompare(b.cells[idx].textContent)
            : b.cells[idx].textContent.localeCompare(a.cells[idx].textContent);
    });
});
```

Uses `localeCompare` for natural sort order.

---

## Known Limitations

| Limitation | Notes |
|---|---|
| Password-protected Office/PDF | Cannot read without password |
| Image-only PDFs | OCR module handles images, but scanned PDFs need the OCR flag enabled |
| Firefox SQLite | Full history requires SQLite reader; current implementation extracts URLs from raw binary |
| Chrome history timestamps | SQLite epoch not decoded; only URLs extracted |
| Event 4688 process creation | Requires "Audit Process Creation" policy; TriageX enables it for future runs |
| Recycle Bin | Reads only `$I` metadata files; does not recover deleted file content |
| MUI Cache | Contains all-time history but may show false positives if registry hasn't been cleaned |
| OCR accuracy | Depends on Windows OCR model quality; small or blurry text may be missed |
