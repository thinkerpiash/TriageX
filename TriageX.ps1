#Requires -Version 5.1
<#
.SYNOPSIS
    TriageX v3.0 - Advanced Forensic Triage and Artifact Collection Tool
.DESCRIPTION
    - Keyword search across ALL drives: file names, folder names, file content
    - Content search: plain text, docx, xlsx, pptx, pdf, images (Windows OCR)
    - Multi-keyword support (comma-separated OR logic)
    - USB / Pendrive history
    - Remote Desktop (RDP) history + inbound event log
    - Browser history (Chrome, Edge, Firefox, IE)
    - Network: active connections, ARP, DNS, Wi-Fi passwords, shares, hosts
    - Recent activity: LNK, Prefetch, RunMRU, TypedPaths
    - Processes (with SHA256), scheduled tasks, startup items, software
    - Security event log analysis
    - HTML report with live per-section filter boxes
.NOTES
    Run as Administrator for full artifact access.
    Version : 3.0
#>

param(
    [string]$Keywords       = "",
    [string]$OutputDir      = "",
    [switch]$Silent,
    [switch]$SkipOCR,
    [switch]$SkipOffice,
    [int]   $MaxFileSizeMB  = 50,
    [string[]]$SearchDrives  = @(),   # leave empty to auto-detect all drives
    [string[]]$ExtraPaths    = @()    # extra path fragments to exclude beyond built-in list
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# ===========================================================
#  SCRIPT-SCOPE STATE  (no param-scoping bugs)
# ===========================================================
$script:OutDir          = ""
$script:KWList          = [System.Collections.Generic.List[string]]::new()
$script:Hits            = [System.Collections.Generic.List[PSObject]]::new()
$script:Report          = [ordered]@{}
$script:RunStart        = $null
$script:SelectedDrives  = @()
$script:ExcludePaths    = [System.Collections.Generic.List[string]]::new()
$script:ModuleTimings   = [ordered]@{}

# ===========================================================
#  CONSOLE HELPERS
# ===========================================================
function Write-Banner {
    Clear-Host
    Write-Host ""
    Write-Host "  ==========================================" -ForegroundColor Cyan
    Write-Host "   TRIAGEX  v3.0  -  Advanced Forensic     " -ForegroundColor Cyan
    Write-Host "   Triage  |  Run as Administrator         " -ForegroundColor DarkCyan
    Write-Host "  ==========================================" -ForegroundColor Cyan
    Write-Host ""
}
function Write-Step { param($m) Write-Host "  [*] $m" -ForegroundColor Yellow }
function Write-Good { param($m) Write-Host "  [+] $m" -ForegroundColor Green  }
function Write-Info { param($m) Write-Host "  [i] $m" -ForegroundColor Cyan   }
function Write-Warn { param($m) Write-Host "  [!] $m" -ForegroundColor Red    }

# ===========================================================
#  INITIALISE
# ===========================================================
function Initialize-TriageX {
    Write-Banner

    $script:RunStart = Get-Date
    Write-Info "Collection started at: $($script:RunStart.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Host ""

    # ---- Custom folder name ----
    $folderName = ''
    if (-not $Silent -and -not $OutputDir) {
        Write-Host "  Output folder name (blank = TriageX_YYYYMMDD_HHMMSS):" -ForegroundColor White
        $folderName = (Read-Host "  Folder name").Trim()
    }
    if ($OutputDir -and $OutputDir.Trim()) {
        $script:OutDir = $OutputDir.Trim()
    } elseif ($folderName) {
        $script:OutDir = "$env:USERPROFILE\Desktop\$folderName"
    } else {
        $script:OutDir = "$env:USERPROFILE\Desktop\TriageX_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    }

    # ---- Keywords ----
    $kwRaw = $Keywords.Trim()
    if (-not $kwRaw -and -not $Silent) {
        Write-Host ""
        Write-Host "  Enter keywords to search (comma-separated, blank to skip):" -ForegroundColor White
        $kwRaw = (Read-Host "  Keywords").Trim()
    }
    if ($kwRaw) {
        $kwRaw -split ',' | ForEach-Object {
            $t = $_.Trim()
            if ($t) { $script:KWList.Add($t) }
        }
        Write-Good "Keywords ($($script:KWList.Count)): $($script:KWList -join ' | ')"
    } else {
        Write-Warn "No keywords -- content search will be skipped."
    }

    # ---- Drive selection (interactive unless -Silent or -SearchDrives supplied) ----
    if ((-not $Silent) -and ($SearchDrives.Count -eq 0)) {
        $available = Get-PSDrive -PSProvider FileSystem |
                     Where-Object { $_.Root -match '^[A-Z]:\\$' } |
                     ForEach-Object {
                         $free = ''
                         try { $free = " ($([math]::Round($_.Free/1GB,1)) GB free)" } catch {}
                         [PSCustomObject]@{ Index=$null; Root=$_.Root; Free=$free; Name=$_.Name }
                     }
        $idx = 1
        foreach ($d in $available) { $d.Index = $idx; $idx++ }

        Write-Host ""
        Write-Host "  +--------------------------------------+" -ForegroundColor DarkCyan
        Write-Host "  |     SELECT DRIVES TO SEARCH          |" -ForegroundColor DarkCyan
        Write-Host "  +--------------------------------------+" -ForegroundColor DarkCyan
        foreach ($d in $available) {
            Write-Host "  |  [$($d.Index)]  $($d.Root)$($d.Free.PadRight(22))|" -ForegroundColor White
        }
        Write-Host "  |  [A]  All drives                     |" -ForegroundColor Green
        Write-Host "  +--------------------------------------+" -ForegroundColor DarkCyan
        $sel = (Read-Host "  Select drives (e.g. 1 or 1,2 or A)").Trim()

        $script:SelectedDrives = if ($sel.ToUpper() -eq 'A' -or -not $sel) {
            # Explicitly enumerate Root from each object
            @($available | ForEach-Object { $_.Root })
        } else {
            $driveMap = @{}
            foreach ($d in $available) { $driveMap["$($d.Index)"] = $d.Root }
            $chosen = [System.Collections.Generic.List[string]]::new()
            foreach ($part in ($sel -split ',')) {
                $k = $part.Trim()
                if ($driveMap.ContainsKey($k)) { $chosen.Add($driveMap[$k]) }
            }
            @($chosen)
        }
        if (-not $script:SelectedDrives -or $script:SelectedDrives.Count -eq 0) {
            Write-Warn "No valid drives selected -- defaulting to all drives"
            $script:SelectedDrives = @($available | ForEach-Object { $_.Root })
        }
        Write-Good "Drives selected: $($script:SelectedDrives -join ', ')"
    } else {
        $script:SelectedDrives = @(
            if ($SearchDrives.Count -gt 0) { $SearchDrives }
            else {
                Get-PSDrive -PSProvider FileSystem |
                    Where-Object { $_.Root -match '^[A-Z]:\\$' } |
                    ForEach-Object { $_.Root }
            }
        )
    }

    # ---- Folder structure ----
    @(
        $script:OutDir,
        "$($script:OutDir)\Artifacts",
        "$($script:OutDir)\KeywordHits",
        "$($script:OutDir)\BrowserHistory",
        "$($script:OutDir)\Network",
        "$($script:OutDir)\USB",
        "$($script:OutDir)\RDP",
        "$($script:OutDir)\Users",
        "$($script:OutDir)\System"
    ) | ForEach-Object { New-Item -ItemType Directory -Path $_ -Force | Out-Null }

    Write-Good "Output: $($script:OutDir)"
    Write-Host ""
}


# ===========================================================
#  MENU
# ===========================================================
function Show-Menu {
    Write-Host "  +------------------------------------------+" -ForegroundColor DarkCyan
    Write-Host "  |       SELECT COLLECTION MODULES          |" -ForegroundColor DarkCyan
    Write-Host "  +------------------------------------------+" -ForegroundColor DarkCyan
    Write-Host "  |  [1]  System Info and Users              |" -ForegroundColor White
    Write-Host "  |  [2]  Keyword Search (All Drives)        |" -ForegroundColor White
    Write-Host "  |  [3]  USB / Pendrive History             |" -ForegroundColor White
    Write-Host "  |  [4]  Remote Desktop (RDP) History       |" -ForegroundColor White
    Write-Host "  |  [5]  Browser History                    |" -ForegroundColor White
    Write-Host "  |  [6]  Network Artifacts                  |" -ForegroundColor White
    Write-Host "  |  [7]  Recent Activity and Prefetch       |" -ForegroundColor White
    Write-Host "  |  [8]  Processes and Scheduled Tasks      |" -ForegroundColor White
    Write-Host "  |  [9]  Event Log Analysis                 |" -ForegroundColor White
    Write-Host "  |  [A]  ALL Modules (Full Triage)          |" -ForegroundColor Green
    Write-Host "  |  [R]  Generate Report and Exit           |" -ForegroundColor Yellow
    Write-Host "  |  [Q]  Quit without Report                |" -ForegroundColor Red
    Write-Host "  +------------------------------------------+" -ForegroundColor DarkCyan
    Write-Host ""
    $c = Read-Host "  Select"
    return $c.ToUpper()
}

# ===========================================================
#  MODULE 1 -- SYSTEM INFO
# ===========================================================
function Get-SystemInfo {
    Write-Step "Collecting system information..."
    $cs   = Get-CimInstance Win32_ComputerSystem
    $os   = Get-CimInstance Win32_OperatingSystem
    $bios = Get-CimInstance Win32_BIOS
    $cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]"Administrator")

    $script:Report["SystemInfo"] = [ordered]@{
        ComputerName   = $env:COMPUTERNAME
        Domain         = "$($cs.Domain)"
        Manufacturer   = "$($cs.Manufacturer)"
        Model          = "$($cs.Model)"
        OS             = "$($os.Caption)"
        OSVersion      = "$($os.Version)"
        OSBuild        = "$($os.BuildNumber)"
        Architecture   = "$($os.OSArchitecture)"
        InstallDate    = "$($os.InstallDate)"
        LastBoot       = "$($os.LastBootUpTime)"
        SerialNumber   = "$($bios.SerialNumber)"
        CPU            = "$($cpu.Name)"
        RAM_GB         = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        CurrentUser    = $env:USERNAME
        CollectionTime = "$(Get-Date)"
        TimeZone       = (Get-TimeZone).DisplayName
        PSVersion      = $PSVersionTable.PSVersion.ToString()
        IsAdmin        = $isAdmin
    }

    $users = Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, Description
    $script:Report["LocalUsers"] = $users
    $users | Export-Csv "$($script:OutDir)\Users\local_users.csv" -NoTypeInformation

    $profiles = Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } |
        Select-Object LocalPath, LastUseTime, @{N="SID";E={$_.SID}}
    $script:Report["UserProfiles"] = $profiles
    $profiles | Export-Csv "$($script:OutDir)\Users\user_profiles.csv" -NoTypeInformation

    Write-Good "System info collected. OS: $($script:Report['SystemInfo'].OS)"
}

# ===========================================================
#  MODULE 2 -- KEYWORD SEARCH (ALL DRIVES)
# ===========================================================
function Add-Hit {
    param([string]$Keyword,[string]$HitType,[string]$FilePath,[string]$Context)
    $script:Hits.Add([PSCustomObject]@{
        Keyword  = $Keyword
        HitType  = $HitType
        FilePath = $FilePath
        FileName = [IO.Path]::GetFileName($FilePath)
        Context  = if ($Context.Length -gt 400) { $Context.Substring(0,400) } else { $Context }
        Time     = (Get-Date).ToString('u')
    })
}

function Test-AnyKeyword {
    param([string]$Text)
    # Normalize whitespace first: 'Cognyte  provides' -> 'Cognyte provides'
    $normText = [regex]::Replace($Text, '[ \t]{2,}', ' ')
    foreach ($kw in $script:KWList) {
        if ($normText.IndexOf($kw, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $kw }
        try { if ($normText -match [regex]::Escape($kw)) { return $kw } } catch {}
    }
    return $null
}

function Get-MatchContext {
    param([string]$Content, [string]$Keyword)
    # Normalize spaces first so context extraction works on whitespace-normalized text
    $normContent = [regex]::Replace($Content, '[ \t]{2,}', ' ')
    $lines   = $normContent -split "`n"
    $matched = $lines | Where-Object {
        $_.IndexOf($Keyword, [StringComparison]::OrdinalIgnoreCase) -ge 0
    } | Select-Object -First 4
    if (-not $matched) {
        # Fallback: search in flattened single-line version
        $flat = [regex]::Replace($normContent, '[\r\n]+', ' ')
        $idx2 = $flat.IndexOf($Keyword, [StringComparison]::OrdinalIgnoreCase)
        if ($idx2 -ge 0) {
            $start = [Math]::Max(0, $idx2 - 60)
            $end   = [Math]::Min($flat.Length, $idx2 + $Keyword.Length + 120)
            $matched = @($flat.Substring($start, $end - $start))
        }
    }
    $ctx = ($matched -join ' | ').Trim()
    if ($ctx.Length -gt 500) { $ctx = $ctx.Substring(0, 500) }
    return $ctx
}

function Read-PlainText {
    param([string]$Path)
    # Try multiple encodings: UTF-8 BOM, UTF-16, UTF-8 no-BOM, Windows-1252
    # This ensures Bengali (and other Unicode) text files are read correctly
    try {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -lt 2) { return '' }
        # Detect BOM
        if ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
            return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
        }
        if ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
            return [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
        }
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            return [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
        }
        # Try UTF-8 (handles most Bengali text saved from modern apps)
        try { return [Text.Encoding]::UTF8.GetString($bytes) } catch {}
        # Fallback to system default encoding
        return [Text.Encoding]::Default.GetString($bytes)
    } catch { return '' }
}

function Read-DocxText {
    param([string]$Path)
    # Robust extractor: opens DOCX as ZIP, reads word/document.xml + word/comments.xml
    # Uses regex on raw XML - handles Bengali, Unicode, rich text, all encodings
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $sb  = [Text.StringBuilder]::new()
        $zip = [IO.Compression.ZipFile]::OpenRead($Path)
        try {
            foreach ($entry in $zip.Entries) {
                $name = $entry.FullName
                if ($name -match '^word/(document|comments|endnotes|footnotes|header\d*|footer\d*)\.xml$') {
                    $rdr = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
                    $xml = $rdr.ReadToEnd(); $rdr.Close()
                    # Extract ALL <w:t> text nodes
                    # Add space at paragraph/cell breaks so cross-cell phrases join correctly
                    $xmlSpaced = [regex]::Replace($xml, '</w:(p|tc|tr)>', ' ')
                    [regex]::Matches($xmlSpaced, '<w:t(?:[^>]*)>([^<]*)</w:t>') | ForEach-Object {
                        $t = $_.Groups[1].Value
                        if ($t) { $sb.Append($t) | Out-Null }
                    }
                    $sb.Append(' ') | Out-Null
                } elseif ($name -match '^docProps/(core|app)\.xml$') {
                    $rdr = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
                    $xml = $rdr.ReadToEnd(); $rdr.Close()
                    [regex]::Matches($xml, '<[^>]+>([^<]{3,})</[^>]+>') | ForEach-Object {
                        $t = $_.Groups[1].Value.Trim()
                        if ($t -and -not $t.StartsWith('<?')) { $sb.Append($t + ' ') | Out-Null }
                    }
                }
            }
        } finally { $zip.Dispose() }
        # Normalize whitespace: collapse multiple spaces/newlines into single space
        # This fixes cross-cell phrases like "Cognyte  provides" -> "Cognyte provides"
        $result = [regex]::Replace($sb.ToString(), '[\s]+', ' ').Trim()
        return $result
    } catch { return '' }
}

function Read-XlsxText {
    param([string]$Path)
    # Robust extractor: opens XLSX/XLS as ZIP, reads sharedStrings + all sheets via regex.
    # The old WindowsBase/XML-DOM approach SKIPPED most text because plain <t>text</t> nodes
    # return a string directly in PS XML DOM (not an object with .'#text'), so the
    # if ($si.t.'#text') check always failed for unattributed <t> elements.
    # This regex approach catches ALL text regardless of XML attributes or nesting.
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        Add-Type -AssemblyName System.Web
        $sb  = [Text.StringBuilder]::new()
        $zip = [IO.Compression.ZipFile]::OpenRead($Path)
        try {
            foreach ($entry in $zip.Entries) {
                $ename = $entry.FullName
                $rdr   = $null
                $xml   = ''
                try {
                    $rdr = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
                    $xml = $rdr.ReadToEnd()
                } finally { if ($rdr) { $rdr.Close() } }
                if (-not $xml) { continue }

                if ($ename -eq 'xl/sharedStrings.xml') {
                    # ALL <t> elements - catches plain text AND xml:space="preserve" text
                    [regex]::Matches($xml, '<t(?:[^>]*)>([^<]+)</t>') | ForEach-Object {
                        $t = [Web.HttpUtility]::HtmlDecode($_.Groups[1].Value)
                        if ($t.Trim()) { $sb.Append($t + ' ') | Out-Null }
                    }
                } elseif ($ename -match '^xl/worksheets/sheet\d+\.xml$') {
                    # Inline strings <is><t>...</t></is>
                    [regex]::Matches($xml, '<t(?:[^>]*)>([^<]+)</t>') | ForEach-Object {
                        $t = [Web.HttpUtility]::HtmlDecode($_.Groups[1].Value)
                        if ($t.Trim()) { $sb.Append($t + ' ') | Out-Null }
                    }
                } elseif ($ename -match '^docProps/(core|app)\.xml$') {
                    [regex]::Matches($xml, '<[^>]+>([^<]{2,})</[^>]+>') | ForEach-Object {
                        $t = $_.Groups[1].Value.Trim()
                        if ($t -and -not $t.StartsWith('<?')) { $sb.Append($t + ' ') | Out-Null }
                    }
                }
            }
        } finally { if ($zip) { $zip.Dispose() } }
        $result = [regex]::Replace($sb.ToString(), '[\s]+', ' ').Trim()
        return $result
    } catch { return '' }
}

function Read-PptxText {
    param([string]$Path)
    # Robust PPTX extractor: reads all slide XML files via ZIP + regex on <a:t> elements.
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        Add-Type -AssemblyName System.Web
        $sb  = [Text.StringBuilder]::new()
        $zip = [IO.Compression.ZipFile]::OpenRead($Path)
        try {
            foreach ($entry in $zip.Entries) {
                $ename = $entry.FullName
                if ($ename -match '^ppt/(slides/slide|notes|notesSlides/notesSlide)\d*\.xml$' -or
                    $ename -match '^docProps/(core|app)\.xml$') {
                    $rdr = $null; $xml = ''
                    try {
                        $rdr = [IO.StreamReader]::new($entry.Open(), [Text.Encoding]::UTF8)
                        $xml = $rdr.ReadToEnd()
                    } finally { if ($rdr) { $rdr.Close() } }
                    if ($xml) {
                        # <a:t> for slide text, <p:t> for some variants
                        [regex]::Matches($xml, '<a:t(?:[^>]*)>([^<]+)</a:t>') | ForEach-Object {
                            $t = [Web.HttpUtility]::HtmlDecode($_.Groups[1].Value)
                            if ($t.Trim()) { $sb.Append($t + ' ') | Out-Null }
                        }
                        [regex]::Matches($xml, '<[^>]+>([^<]{3,})</[^>]+>') | ForEach-Object {
                            $t = $_.Groups[1].Value.Trim()
                            if ($t -and -not $t.StartsWith('<?')) { $sb.Append($t + ' ') | Out-Null }
                        }
                    }
                }
            }
        } finally { if ($zip) { $zip.Dispose() } }
        $result = [regex]::Replace($sb.ToString(), '[\s]+', ' ').Trim()
        return $result
    } catch { return '' }
}
function Read-PdfText {
    param([string]$Path)

    # Method 1: pdftotext if installed
    if (Get-Command 'pdftotext' -EA SilentlyContinue) {
        $tmp = [IO.Path]::GetTempFileName() + '.txt'
        & pdftotext -q $Path $tmp
        $txt = Read-PlainText $tmp
        Remove-Item $tmp -Force -EA 0
        if ($txt.Trim().Length -gt 10) { return $txt }
    }

    # Method 2: Universal pure-PowerShell extractor
    # Works on ALL PDF types: uncompressed, FlateDecode, CIDFont+ToUnicode CMap,
    # WinAnsiEncoding, kerned text. Strategy:
    # (A) Build ToUnicode CMap from ALL stream types (compressed + uncompressed)
    # (B) Decode all hex glyph IDs using the CMap
    # (C) Extract literal parenthesis strings from TJ/Tj operators
    # (D) Raw ASCII fallback
    # (E) De-kern the result
    try {
        $bytes  = [IO.File]::ReadAllBytes($Path)
        $latin  = [Text.Encoding]::Latin1.GetString($bytes)
        $sb     = [Text.StringBuilder]::new()

        # ---- Step 1: Collect ALL stream texts (compressed AND uncompressed) ----
        $allStreamTexts = [System.Collections.Generic.List[string]]::new()
        $searchFrom = 0
        while ($searchFrom -lt $latin.Length - 10) {
            $si = $latin.IndexOf('stream', $searchFrom)
            if ($si -lt 0) { break }
            $di = $si + 6
            if ($di -lt $bytes.Length -and $bytes[$di] -eq 13) { $di++ }
            if ($di -lt $bytes.Length -and $bytes[$di] -eq 10) { $di++ }
            $ei = $latin.IndexOf('endstream', $di)
            if ($ei -lt 0) { $searchFrom = $si + 6; continue }
            $dlen = $ei - $di
            if ($dlen -gt 0 -and $dlen -lt 12000000) {
                # Uncompressed stream
                $rawSt = [Text.Encoding]::Latin1.GetString($bytes, $di, [Math]::Min($dlen, 200000))
                $allStreamTexts.Add($rawSt)
                # Compressed stream (zlib - try skipping 0, 1, or 2 header bytes)
                if ($bytes[$di] -eq 0x78) {
                    foreach ($skip in @(2, 0)) {
                        try {
                            $ms  = [IO.MemoryStream]::new($bytes, $di + $skip, $dlen - $skip)
                            $ds  = [IO.Compression.DeflateStream]::new($ms, [IO.Compression.CompressionMode]::Decompress)
                            $out = [IO.MemoryStream]::new()
                            $ds.CopyTo($out); $ds.Close(); $ms.Close()
                            $allStreamTexts.Add([Text.Encoding]::Latin1.GetString($out.ToArray()))
                            $out.Close()
                            break
                        } catch {}
                    }
                }
            }
            $searchFrom = $ei + 9
        }

        # ---- Step 2: Build ToUnicode CMap from any stream containing begincmap ----
        $gmap = [System.Collections.Generic.Dictionary[string,int]]::new()
        foreach ($stTxt in $allStreamTexts) {
            if ($stTxt.IndexOf('begincmap') -lt 0) { continue }
            # Parse beginbfchar...endbfchar
            [regex]::Matches($stTxt, 'beginbfchar(.*?)endbfchar', [Text.RegularExpressions.RegexOptions]::Singleline) | ForEach-Object {
                [regex]::Matches($_.Groups[1].Value, '<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>') | ForEach-Object {
                    $gid = $_.Groups[1].Value.ToUpper()
                    $cp  = [Convert]::ToInt32($_.Groups[2].Value, 16)
                    $gmap[$gid] = $cp
                }
            }
            # Parse beginbfrange...endbfrange
            [regex]::Matches($stTxt, 'beginbfrange(.*?)endbfrange', [Text.RegularExpressions.RegexOptions]::Singleline) | ForEach-Object {
                [regex]::Matches($_.Groups[1].Value, '<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>') | ForEach-Object {
                    $sg = [Convert]::ToInt32($_.Groups[1].Value, 16)
                    $eg = [Convert]::ToInt32($_.Groups[2].Value, 16)
                    $su = [Convert]::ToInt32($_.Groups[3].Value, 16)
                    for ($j = 0; $j -le ($eg - $sg); $j++) {
                        $gmap[([string]::Format('{0:X4}', $sg + $j))] = $su + $j
                    }
                }
            }
        }

        # ---- Step 3: Extract text from ALL streams ----
        foreach ($stTxt in $allStreamTexts) {
            if ($stTxt.Length -lt 5) { continue }

            # Decode hex glyph strings using CMap (handles CIDFont PDFs like Miswak, Bengali reports)
            [regex]::Matches($stTxt, '\[([^\[\]]{1,3000})\]\s*TJ') | ForEach-Object {
                $arr = $_.Groups[1].Value
                # Extract hex parts
                [regex]::Matches($arr, '<([0-9A-Fa-f]+)>') | ForEach-Object {
                    $hex = $_.Groups[1].Value
                    $i = 0
                    while ($i -le $hex.Length - 4) {
                        $gid = $hex.Substring($i, 4).ToUpper()
                        $cp  = 0
                        if ($gmap.TryGetValue($gid, [ref]$cp)) {
                            try { $sb.Append([char]$cp) | Out-Null } catch {}
                        } elseif ($hex.Length % 2 -eq 0) {
                            # Fallback: treat as UTF-16BE
                            try {
                                $b1 = [Convert]::ToByte($hex.Substring($i,2),16)
                                $b2 = [Convert]::ToByte($hex.Substring($i+2,2),16)
                                $cpFb = $b1 * 256 + $b2
                                if ($cpFb -ge 32 -and $cpFb -le 126) { $sb.Append([char]$cpFb) | Out-Null }
                            } catch {}
                        }
                        $i += 4
                    }
                }
                # Extract literal parts from same TJ array (WinAnsiEncoding)
                [regex]::Matches($arr, '\(([^)]*)\)') | ForEach-Object {
                    $lit = $_.Groups[1].Value
                    $p = ($lit.ToCharArray() | Where-Object { [int]$_ -ge 32 -and [int]$_ -le 126 }) -join ''
                    if ($p.Trim()) { $sb.Append($p) | Out-Null }
                }
                $sb.Append(' ') | Out-Null
            }

            # Simple Tj operator
            [regex]::Matches($stTxt, '\(([^)]{1,400})\)\s*Tj') | ForEach-Object {
                $lit = $_.Groups[1].Value
                $p = ($lit.ToCharArray() | Where-Object { [int]$_ -ge 32 -and [int]$_ -le 126 }) -join ''
                if ($p.Trim()) { $sb.Append($p + ' ') | Out-Null }
            }

            # Raw ASCII chunks from stream (catches uncompressed and metadata)
            [regex]::Matches($stTxt, '[\x20-\x7E]{5,}') | ForEach-Object {
                $sb.Append($_.Value + ' ') | Out-Null
            }
        }

        # Also scan the whole raw file for ASCII (catches PDF object text, metadata)
        [regex]::Matches($latin, '[\x20-\x7E]{5,}') | ForEach-Object {
            $sb.Append($_.Value + ' ') | Out-Null
        }

        $rawText = $sb.ToString()
        if ($rawText.Trim().Length -lt 5) { return '' }

        # ---- Step 4: Pre-normalize spaces ----
        $rawText = [regex]::Replace($rawText, '[ \t]{2,}', ' ').Trim()

        # ---- Step 5: CamelCase splitting ----
        # 'MonthlyReport' -> 'Monthly Report', '31Dec' -> '31 Dec', '1991pcs' -> '1991 pcs'
        $camelSplit = $rawText
        $camelSplit = [regex]::Replace($camelSplit, '([a-z])([A-Z])', '$1 $2')
        $camelSplit = [regex]::Replace($camelSplit, '([A-Za-z])(\d)', '$1 $2')
        $camelSplit = [regex]::Replace($camelSplit, '(\d)([A-Za-z])', '$1 $2')

        # ---- Step 6: De-kern ----
        # PDF kerning splits 'Miswak' -> 'M i s w a k' - collapse it back
        $dekerned = $rawText
        for ($pass = 0; $pass -lt 15; $pass++) {
            $prev     = $dekerned
            $dekerned = [regex]::Replace($dekerned, '(?<=[A-Za-z0-9,./])( )(?=[A-Za-z0-9,./])', '')
            if ($dekerned -eq $prev) { break }
        }

        # Return all variants: raw + camelSplit (for phrases) + dekerned (for kerned words)
        # Keyword matching searches all three so 'Monthly Report', 'MonthlyReport',
        # 'M o n t h l y' all match correctly
        return "$rawText`n$camelSplit`n$dekerned"
    } catch {}
    return ''
}

function Read-ImageOCR {
    param([string]$Path)
    if ($SkipOCR) { return '' }
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
        $null = [Windows.Media.Ocr.OcrEngine,Windows.Media.Ocr,ContentType=WindowsRuntime]
        $null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime]

        function Aw {
            param($Task, [type]$T)
            $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
                  Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 } |
                  Select-Object -First 1).MakeGenericMethod($T)
            $n = $m.Invoke($null, @($Task)); $n.Wait(); $n.Result
        }
        $absPath = (Resolve-Path $Path).Path
        $sf  = Aw ([Windows.Storage.StorageFile]::GetFileFromPathAsync($absPath)) ([Windows.Storage.StorageFile])
        $st  = Aw ($sf.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
        $dec = Aw ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($st)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bmp = Aw ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
        $res = Aw ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
        $st.Dispose()
        return $res.Text
    } catch { return '' }
}

function Invoke-KeywordSearch {
    if ($script:KWList.Count -eq 0) {
        Write-Warn "No keywords -- skipping keyword search."
        return
    }

    # Only exclusion: the TriageX output folder itself (prevents self-hits in its own report).
    # Add custom path fragments with: -ExtraPaths '\SomeFolder\','\AnotherFolder\'
    # ---- Build exclusion check (exact path prefix, not regex match) ----
    # We use -like for exclusion to avoid regex special char issues with paths
    $script:ExcludePaths = [System.Collections.Generic.List[string]]::new()
    if ($script:OutDir) { $script:ExcludePaths.Add($script:OutDir.TrimEnd('\')) }
    # Also exclude previous TriageX output folders on Desktop
    Get-ChildItem "$env:USERPROFILE\Desktop" -Directory -EA 0 |
        Where-Object { $_.Name -match '^\w.*TriageX' -and $_.FullName -ne $script:OutDir } |
        ForEach-Object { $script:ExcludePaths.Add($_.FullName.TrimEnd('\')) }
    # User-supplied extra exclusions
    if ($ExtraPaths -and $ExtraPaths.Count -gt 0) {
        $ExtraPaths | ForEach-Object { if ($_.Trim()) { $script:ExcludePaths.Add($_.Trim().TrimEnd('\')) } }
        Write-Info "Custom path exclusions: $($ExtraPaths -join ', ')"
    }
    Write-Info "Excluded paths: $($script:ExcludePaths.Count) (TriageX output folders)"

    # ---- Resolve drives to search ----
    # $script:SelectedDrives is set by Initialize-TriageX from the drive menu
    $drivesToSearch = @()
    if ($script:SelectedDrives -and @($script:SelectedDrives).Count -gt 0) {
        $drivesToSearch = @($script:SelectedDrives)
    } elseif ($SearchDrives -and @($SearchDrives).Count -gt 0) {
        $drivesToSearch = @($SearchDrives)
    } else {
        $drivesToSearch = @(Get-PSDrive -PSProvider FileSystem |
            Where-Object { $_.Root -match '^[A-Z]:\\$' } |
            ForEach-Object { $_.Root })
    }

    if ($drivesToSearch.Count -eq 0) {
        Write-Warn "No drives found to search! Defaulting to C:\"
        $drivesToSearch = @('C:\')
    }

    $modStart = Get-Date
    Write-Step "Keyword search across: $($drivesToSearch -join ', ')"
    Write-Info "Start: $($modStart.ToString('HH:mm:ss'))"
    Write-Info "Keywords ($($script:KWList.Count)): $($script:KWList -join ' | ')"
    Write-Info "No built-in path exclusions -- searching every folder except TriageX output"

    $contentExtensions = @(
        '*.txt','*.log','*.csv','*.xml','*.json','*.ini','*.cfg','*.conf',
        '*.html','*.htm','*.bat','*.ps1','*.vbs','*.py','*.js','*.sql','*.md',
        '*.docx','*.xlsx','*.pptx','*.pdf',
        '*.png','*.jpg','*.jpeg','*.bmp','*.tiff','*.gif',
        '*.rtf','*.odt','*.ods','*.odp'
    )

    $totalFiles   = 0
    $totalFolders = 0
    $skipped      = 0
    $excluded     = 0

    foreach ($drive in $drivesToSearch) {
        if (-not (Test-Path $drive)) { continue }
        Write-Info "Scanning drive: $drive"

        # ---- 1. FOLDER NAME SEARCH ----
        Write-Host "    [>] Scanning folder names on $drive ..." -ForegroundColor DarkGray
        Get-ChildItem -Path $drive -Recurse -Directory -EA SilentlyContinue |
            ForEach-Object {
                $fp = $_.FullName
                # Skip if path starts with any excluded prefix
                $isExcluded = $false
                foreach ($ex in $script:ExcludePaths) {
                    if ($fp -like "$ex*") { $isExcluded = $true; break }
                }
                if ($isExcluded) { $excluded++; return }
                $totalFolders++
                $kw = Test-AnyKeyword $_.Name
                if ($kw) { Add-Hit $kw 'Folder-Name' $fp "Folder name matches: $($_.Name)" }
            }

        # ---- 2. FILE NAME + CONTENT SEARCH ----
        Write-Host "    [>] Scanning files on $drive ..." -ForegroundColor DarkGray
        Get-ChildItem -Path $drive -Recurse -File -EA SilentlyContinue |
            ForEach-Object {
                $f  = $_
                $fp = $f.FullName
                # Skip excluded paths (TriageX output dirs)
                $isExcluded = $false
                foreach ($ex in $script:ExcludePaths) {
                    if ($fp -like "$ex*") { $isExcluded = $true; break }
                }
                if ($isExcluded) { $excluded++; return }

                $totalFiles++
                if ($totalFiles % 2000 -eq 0 -and -not $Silent) {
                    $elapsed = (Get-Date) - $modStart
                    $rate    = if ($elapsed.TotalSeconds -gt 0) { [math]::Round($totalFiles / $elapsed.TotalSeconds, 0) } else { 0 }
                    Write-Host "    Files: $totalFiles | Hits: $($script:Hits.Count) | Rate: $rate/s | Elapsed: $([math]::Round($elapsed.TotalMinutes,1))min" -ForegroundColor DarkGray
                }

                # File NAME match (any extension)
                $kw = Test-AnyKeyword $f.Name
                if ($kw) { Add-Hit $kw 'File-Name' $fp "File name matches: $($f.Name)" }

                # Content match (supported extensions + size limit)
                $ext = $f.Extension.ToLower()
                $inContentList = $contentExtensions | Where-Object { $f.Name -like $_ }
                if ($inContentList -and $f.Length -lt ($MaxFileSizeMB * 1MB)) {
                    $text = ''
                    if ($ext -match '^\.(txt|log|csv|xml|json|ini|cfg|conf|html?|bat|ps1|vbs|py|js|sql|md|rtf)$') {
                        $text = Read-PlainText $fp
                    } elseif ($ext -match '^\.(docx|odt)$') {
                        if (-not $SkipOffice) { $text = Read-DocxText $fp }
                    } elseif ($ext -match '^\.(xlsx|ods)$') {
                        if (-not $SkipOffice) { $text = Read-XlsxText $fp }
                    } elseif ($ext -match '^\.(pptx|odp)$') {
                        if (-not $SkipOffice) { $text = Read-PptxText $fp }
                    } elseif ($ext -eq '.pdf') {
                        $text = Read-PdfText $fp
                    } elseif ($ext -match '^\.(png|jpe?g|bmp|tiff|gif)$') {
                        $text = Read-ImageOCR $fp
                    }

                    if ($text) {
                        # Normalize whitespace so multi-space gaps don't break phrase matching
                        $normText = [regex]::Replace($text, '[ \t]{2,}', ' ')
                        foreach ($kw2 in $script:KWList) {
                            if ($normText.IndexOf($kw2, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                                $ctx = Get-MatchContext $normText $kw2
                                Add-Hit $kw2 "Content-$($ext.TrimStart('.'))" $fp $ctx
                            }
                        }
                    }
                } elseif ($f.Length -ge ($MaxFileSizeMB * 1MB) -and $inContentList) {
                    $skipped++
                }
            }
    }

    $modEnd = Get-Date
    $modDur = ($modEnd - $modStart)
    Write-Good "Search completed at $($modEnd.ToString('HH:mm:ss')) | Duration: $([math]::Round($modDur.TotalMinutes,1)) min"
    $script:ModuleTimings["KeywordSearch"] = [PSCustomObject]@{
        Module    = "Keyword Search"
        StartTime = $modStart.ToString('HH:mm:ss')
        EndTime   = $modEnd.ToString('HH:mm:ss')
        Duration  = "$([math]::Round($modDur.TotalMinutes,1)) min"
    }
    $script:Report["KeywordSearch"] = [ordered]@{
        Keywords            = ($script:KWList -join ', ')
        DrivesSearched      = ($drivesToSearch -join ', ')
        TotalFiles          = $totalFiles
        TotalFolders        = $totalFolders
        ExcludedOutputDirs  = $excluded
        SkippedLarge        = $skipped
        Duration            = "$([math]::Round($modDur.TotalMinutes,2)) min"
        HitCount            = $script:Hits.Count
    }
    $script:Hits | Export-Csv "$($script:OutDir)\KeywordHits\keyword_hits.csv" -NoTypeInformation
    Write-Good "Search done. Files: $totalFiles | Folders: $totalFolders | Hits: $($script:Hits.Count)"
}

# ===========================================================
#  MODULE 3 -- USB HISTORY
# ===========================================================
function Get-USBHistory {
    Write-Step "Collecting USB / Pendrive history (all ControlSets)..."
    $devices = [System.Collections.Generic.List[PSObject]]::new()
    $seen    = [System.Collections.Generic.HashSet[string]]::new()

    # Helper: convert binary FILETIME registry value to readable DateTime
    function Convert-FileTime {
        param($val)
        try {
            if ($null -eq $val) { return '' }
            $bytes = $null
            if ($val -is [byte[]]) { $bytes = $val }
            elseif ($val -is [string] -and $val) { return $val }  # already a string
            else { return '' }
            if ($bytes.Count -lt 8) { return '' }
            $ft = [BitConverter]::ToInt64($bytes, 0)
            if ($ft -le 0) { return '' }
            $dt = [DateTime]::FromFileTimeUtc($ft)
            return $dt.ToString('yyyy-MM-dd HH:mm:ss UTC')
        } catch { return '' }
    }

    # Search ALL ControlSets (CurrentControlSet, ControlSet001, ControlSet002, etc.)
    $controlSets = @('CurrentControlSet') +
        (Get-ChildItem 'HKLM:\SYSTEM' -EA 0 |
         Where-Object { $_.PSChildName -match '^ControlSet\d+$' } |
         ForEach-Object { $_.PSChildName })

    foreach ($cs in ($controlSets | Select-Object -Unique)) {
        $usbRoot = "HKLM:\SYSTEM\$cs\Enum\USBSTOR"
        if (-not (Test-Path $usbRoot)) { continue }

        foreach ($cls in (Get-ChildItem $usbRoot -EA 0)) {
            foreach ($inst in (Get-ChildItem $cls.PSPath -EA 0)) {
                $serial = $inst.PSChildName -replace '&\d$',''
                if (-not $seen.Add($serial)) { continue }   # deduplicate across ControlSets

                $p  = Get-ItemProperty $inst.PSPath -EA 0
                $fn = if ($p) { "$($p.FriendlyName)" } else { '' }
                $mf = if ($p) { "$($p.Mfg)" }          else { '' }

                # Read timestamps from Properties sub-key
                $fi = ''; $la = ''; $lr = ''
                $propPath = "$($inst.PSPath)\Properties\{83da6326-97a6-4088-9453-a1923f573b29}"
                if (Test-Path $propPath) {
                    $pv = Get-ItemProperty $propPath -EA 0
                    if ($pv) {
                        $fi = Convert-FileTime $pv.'0065'   # First install
                        $la = Convert-FileTime $pv.'0066'   # Last arrival
                        $lr = Convert-FileTime $pv.'0067'   # Last removal
                        # Fallback: key 0064 is sometimes used instead of 0066
                        if (-not $la) { $la = Convert-FileTime $pv.'0064' }
                    }
                }

                # Also check device parameters for drive letter
                $driveLetter = ''
                $logConf = "$($inst.PSPath)\Device Parameters\Partmgr"
                if (Test-Path $logConf) {
                    $dp = Get-ItemProperty $logConf -EA 0
                    if ($dp) { $driveLetter = "$($dp.DiskId)" }
                }

                $devices.Add([PSCustomObject]@{
                    ControlSet   = $cs
                    FriendlyName = $fn
                    Manufacturer = $mf
                    SerialNumber = $serial
                    DeviceType   = ($cls.PSChildName -replace 'Disk&Ven_','' -replace '&Prod_',' ')
                    FirstInstall = $fi
                    LastArrival  = $la
                    LastRemoval  = $lr
                })
            }
        }
    }

    # Also collect from Windows Event Log (Plug and Play / Device events)
    Write-Host "    [>] Checking device event logs..." -ForegroundColor DarkGray
    $usbEvents = [System.Collections.Generic.List[PSObject]]::new()
    $eventSources = @(
        @{ Log = 'System';                                             Id = @(20001,20003) }
        @{ Log = 'Microsoft-Windows-Kernel-PnP/Configuration';         Id = @(400,410,430) }
        @{ Log = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Id = @(2003,2100,2101) }
    )
    foreach ($evtSrc in $eventSources) {
        Get-WinEvent -FilterHashtable @{ LogName = $evtSrc.Log; Id = $evtSrc.Id } -MaxEvents 200 -EA 0 |
            Where-Object { $_.Message -match 'USB|storage|disk|removable' } |
            ForEach-Object {
                # Parse structured message into readable fields
                $msg  = $_.Message
                $dev  = if ($msg -match 'VID_([0-9A-F]+)&PID_([0-9A-F]+)') { "VID=$($Matches[1]) PID=$($Matches[2])" } else { '' }
                $drvr = if ($msg -match '\\([^\\]+\.sys)')              { $Matches[1] }                           else { '' }
                $sum  = ($msg -split '
?
' | Where-Object { $_.Trim() } | Select-Object -First 3) -join ' | '
                if ($sum.Length -gt 300) { $sum = $sum.Substring(0,300) + '...' }
                $usbEvents.Add([PSCustomObject]@{
                    Time       = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    EventID    = $_.Id
                    LogSource  = $evtSrc.Log -replace 'Microsoft-Windows-',''
                    Action     = switch ($_.Id) {
                        20001 { 'Device Installed' }
                        20003 { 'Device Removed/Changed' }
                        400   { 'PnP Device Added' }
                        410   { 'PnP Device Removed' }
                        430   { 'PnP Driver Loaded' }
                        2003  { 'USB Device Connected' }
                        2100  { 'USB Device Disconnected' }
                        2101  { 'USB Device Disconnected (cleanup)' }
                        default { "Event $($_.Id)" }
                    }
                    DeviceInfo = $dev
                    Driver     = $drvr
                    Summary    = $sum
                })
            }
    }

    # SetupAPI dev log - every USB device ever installed, with timestamps
    $setupLog     = "$env:SystemRoot\INF\setupapi.dev.log"
    $setupEntries = [System.Collections.Generic.List[PSObject]]::new()
    if (Test-Path $setupLog) {
        Write-Host "    [>] Reading SetupAPI log..." -ForegroundColor DarkGray
        $logContent  = Get-Content $setupLog -EA 0
        $blockTime   = ''; $blockTitle = ''; $blockLines = [System.Collections.Generic.List[string]]::new()
        $inUSBBlock  = $false

        foreach ($line in $logContent) {
            # New section header: >>> [Install Device - USBSTOR\...] 2024/04/06 10:30:00.000
            if ($line -match '>>>\s+\[(.+?)\]') {
                # Save previous block if it was USB
                if ($inUSBBlock -and $blockTitle) {
                    # Extract device friendly name from block lines
                    $friendlyLine = $blockLines | Where-Object { $_ -match 'friendly name|FriendlyName|Description' } | Select-Object -First 1
                    $friendly = if ($friendlyLine -match '=\s*"?([^"]+)"?\s*$') { $Matches[1] } else { '' }
                    # Extract VID/PID
                    $vidpid = ''
                    if ($blockTitle -match 'VID_([0-9A-Fa-f]+)&PID_([0-9A-Fa-f]+)') {
                        $vidpid = "VID=$($Matches[1]) PID=$($Matches[2])"
                    }
                    # Extract install result
                    $resultLine = $blockLines | Where-Object { $_ -match 'ndis|Result\s*=' } | Select-Object -First 1
                    $result = if ($blockLines -join ' ' -match 'successfully') { 'Success' } `
                              elseif ($blockLines -join ' ' -match 'fail|error') { 'Failed' } else { 'Unknown' }
                    # Decode action from title
                    $action = if ($blockTitle -match 'Install') { 'Device Installed' } `
                              elseif ($blockTitle -match 'Delete') { 'Device Removed' } `
                              elseif ($blockTitle -match 'Update') { 'Driver Updated' } else { 'Device Event' }

                    $setupEntries.Add([PSCustomObject]@{
                        Time       = $blockTime
                        Action     = $action
                        DeviceType = if ($blockTitle -match 'USBSTOR\\\\([^\\\\&]+)') { $Matches[1] } else { 'USB' }
                        VID_PID    = $vidpid
                        FriendlyName = $friendly
                        Result     = $result
                        RawTitle   = $blockTitle.Substring(0, [Math]::Min(80, $blockTitle.Length))
                    })
                }
                $blockTitle = $Matches[1]
                $timeM = [regex]::Match($line, '\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}')
                $blockTime  = if ($timeM.Success) { $timeM.Value } else { '' }
                $blockLines.Clear()
                $inUSBBlock = $blockTitle -match 'USB|USBSTOR|HID'
            } elseif ($inUSBBlock) {
                $blockLines.Add($line) | Out-Null
            }
        }
    }

    # LNK shortcuts pointing to removable (non-C) drives
    $sh = New-Object -ComObject WScript.Shell
    $lnkUSB = Get-ChildItem "$env:APPDATA\Microsoft\Windows\Recent" -Filter '*.lnk' -EA 0 |
        ForEach-Object {
            try {
                $lnk = $sh.CreateShortcut($_.FullName)
                if ($lnk.TargetPath -match '^[D-Zd-z]:\\') {
                    [PSCustomObject]@{
                        LNKFile  = $_.Name
                        Target   = $lnk.TargetPath
                        Accessed = $_.LastWriteTime
                    }
                }
            } catch { $null }
        } | Where-Object { $_ }

    # Keyword match
    foreach ($item in $lnkUSB) {
        $kw = Test-AnyKeyword $item.Target
        if ($kw) { Add-Hit $kw 'USB-Path' $item.Target "Removable drive path: $($item.Target)" }
        $kw2 = Test-AnyKeyword $item.LNKFile
        if ($kw2) { Add-Hit $kw2 'USB-Filename' $item.Target "File on removable drive: $($item.LNKFile)" }
    }
    foreach ($d in $devices) {
        $kw = Test-AnyKeyword "$($d.FriendlyName) $($d.SerialNumber)"
        if ($kw) { Add-Hit $kw 'USB-Device' "USBSTOR\$($d.SerialNumber)" "USB device: $($d.FriendlyName)" }
    }

    $script:Report["USBHistory"] = @{
        Devices      = $devices
        Events       = $usbEvents
        SetupLog     = $setupEntries
        LNKonUSB     = $lnkUSB
    }
    $devices      | Export-Csv "$($script:OutDir)\USB\usb_devices.csv"    -NoTypeInformation
    $lnkUSB       | Export-Csv "$($script:OutDir)\USB\usb_lnk_files.csv"  -NoTypeInformation -EA 0
    $usbEvents    | Export-Csv "$($script:OutDir)\USB\usb_events.csv"     -NoTypeInformation -EA 0
    $setupEntries | Export-Csv "$($script:OutDir)\USB\usb_setupapi.csv"   -NoTypeInformation -EA 0
    Write-Good "USB: $($devices.Count) device(s) | $($usbEvents.Count) events | $($setupEntries.Count) setup log entries | $(@($lnkUSB).Count) LNK shortcuts"
}

# ===========================================================
#  MODULE 4 -- RDP HISTORY
# ===========================================================
function Get-RDPHistory {
    Write-Step "Collecting RDP history..."
    $allRDP = [System.Collections.Generic.List[PSObject]]::new()

    $srvKey = 'HKCU:\Software\Microsoft\Terminal Server Client\Servers'
    if (Test-Path $srvKey) {
        foreach ($s in (Get-ChildItem $srvKey -EA 0)) {
            $u = (Get-ItemProperty $s.PSPath -EA 0).UsernameHint
            $allRDP.Add([PSCustomObject]@{
                Direction = 'Outbound-Client'; ServerIP = $s.PSChildName
                Username  = "$u"; Source = 'Registry-Servers'; Time = 'Unknown'
            })
        }
    }
    $defKey = 'HKCU:\Software\Microsoft\Terminal Server Client\Default'
    if (Test-Path $defKey) {
        $dp = Get-ItemProperty $defKey -EA 0
        if ($dp) {
            foreach ($i in 0..9) {
                $v = $dp."MRU$i"
                if ($v) {
                    $allRDP.Add([PSCustomObject]@{
                        Direction = 'Outbound-Client'; ServerIP = $v
                        Username  = ''; Source = "Registry-Default-MRU$i"; Time = 'Unknown'
                    })
                }
            }
        }
    }

    $rdpLogon = Get-WinEvent -FilterHashtable @{
        LogName = 'Security'; Id = @(4624,4625,4778,4779)
    } -MaxEvents 500 -EA 0 | ForEach-Object {
        $xml   = [Xml]$_.ToXml()
        $nodes = $xml.Event.EventData.Data
        $lt    = ($nodes | Where-Object { $_.Name -eq 'LogonType' }).'#text'
        if ($lt -in @('10','3')) {
            [PSCustomObject]@{
                Direction   = 'Inbound-EventLog'
                EventID     = $_.Id
                Time        = "$($_.TimeCreated)"
                Username    = ($nodes | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
                SourceIP    = ($nodes | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
                LogonType   = $lt
                WorkStation = ($nodes | Where-Object { $_.Name -eq 'WorkstationName' }).'#text'
                Source      = 'Security-EventLog'
            }
        }
    } | Where-Object { $_ }

    # Keyword match on IPs
    foreach ($r in $allRDP) {
        $kw = Test-AnyKeyword $r.ServerIP
        if ($kw) { Add-Hit $kw 'RDP-IP' 'RDP-Registry' "RDP connection to $($r.ServerIP) by $($r.Username)" }
    }

    $script:Report["RDPHistory"] = @{ Connections = $allRDP; LogonEvents = $rdpLogon }
    $allRDP   | Export-Csv "$($script:OutDir)\RDP\rdp_connections.csv"  -NoTypeInformation
    $rdpLogon | Export-Csv "$($script:OutDir)\RDP\rdp_logon_events.csv" -NoTypeInformation -EA 0
    Write-Good "RDP: $($allRDP.Count) registry entries | $(@($rdpLogon).Count) event log entries"
}

# ===========================================================
#  MODULE 5 -- BROWSER HISTORY
# ===========================================================
function Get-BrowserHistory {
    Write-Step "Collecting browser history..."
    $all = [System.Collections.Generic.List[PSObject]]::new()

    function Read-ChromiumDB {
        param([string]$ProfilePath, [string]$BrowserName)
        $hf = Join-Path $ProfilePath 'History'
        if (-not (Test-Path $hf)) { return }
        $tmp = "$($script:OutDir)\BrowserHistory\${BrowserName}_History.db"
        Copy-Item $hf $tmp -Force -EA 0
        if (Test-Path $tmp) {
            $bytes = [IO.File]::ReadAllBytes($tmp)
            $text  = [Text.Encoding]::UTF8.GetString($bytes)
            [regex]::Matches($text, 'https?://[^\x00-\x1F"]{10,200}') | ForEach-Object {
                $all.Add([PSCustomObject]@{ Browser = $BrowserName; URL = $_.Value })
            }
        }
    }

    Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data" -Directory -EA 0 |
        Where-Object { $_.Name -match '^(Default|Profile)' } |
        ForEach-Object { Read-ChromiumDB $_.FullName "Chrome_$($_.Name)" }

    Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Edge\User Data" -Directory -EA 0 |
        Where-Object { $_.Name -match '^(Default|Profile)' } |
        ForEach-Object { Read-ChromiumDB $_.FullName "Edge_$($_.Name)" }

    Get-ChildItem "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -EA 0 | ForEach-Object {
        $pl = Join-Path $_.FullName 'places.sqlite'
        if (Test-Path $pl) {
            $tmp = "$($script:OutDir)\BrowserHistory\FF_$($_.Name)_places.db"
            Copy-Item $pl $tmp -Force -EA 0
            if (Test-Path $tmp) {
                $bytes = [IO.File]::ReadAllBytes($tmp)
                $text  = [Text.Encoding]::UTF8.GetString($bytes)
                [regex]::Matches($text, 'https?://[^\x00-\x1F"]{10,200}') | ForEach-Object {
                    $all.Add([PSCustomObject]@{ Browser = "Firefox_$($_.Name)"; URL = $_.Value })
                }
            }
        }
    }

    $ieKey = 'HKCU:\Software\Microsoft\Internet Explorer\TypedURLs'
    if (Test-Path $ieKey) {
        $ip = Get-ItemProperty $ieKey -EA 0
        if ($ip) {
            $ip.PSObject.Properties | Where-Object { $_.Name -match '^url' } | ForEach-Object {
                if ($_.Value) { $all.Add([PSCustomObject]@{ Browser = 'IE'; URL = $_.Value }) }
            }
        }
    }

    # Keyword match on URLs
    foreach ($row in $all) {
        $kw = Test-AnyKeyword $row.URL
        if ($kw) { Add-Hit $kw 'Browser-URL' "Browser:$($row.Browser)" "URL: $($row.URL)" }
    }

    $uniq = $all | Sort-Object URL -Unique

    # ---- Top Domains ----
    $domainCounts = @{}
    foreach ($u in $uniq) {
        $m = [regex]::Match($u.URL, 'https?://(?:www\.)?([^/?#:]+)')
        if ($m.Success) { $d = $m.Groups[1].Value.ToLower(); $domainCounts[$d] = ($domainCounts[$d] -as [int]) + 1 }
    }
    $topDomainsList = $domainCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 30 |
        ForEach-Object { [PSCustomObject]@{ Domain = $_.Key; Visits = $_.Value } }

    # ---- Top IPs directly visited ----
    $ipCounts = @{}
    foreach ($u in $uniq) {
        if ($u.URL -match 'https?://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') {
            $ip = $Matches[1]; $ipCounts[$ip] = ($ipCounts[$ip] -as [int]) + 1
        }
    }
    $topIPsList = $ipCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 20 |
        ForEach-Object { [PSCustomObject]@{ IPAddress = $_.Key; Visits = $_.Value } }

    # ---- Search Queries extracted from URLs ----
    $searchQueries = [System.Collections.Generic.List[PSObject]]::new()
    $searchEnginePatterns = @(
        @{ E='Google';     P='google\.[a-z.]+/search\?(?:[^&]+&)*q=([^&]+)' }
        @{ E='Bing';       P='bing\.com/search\?(?:[^&]+&)*q=([^&]+)' }
        @{ E='DuckDuckGo'; P='duckduckgo\.com/\?(?:[^&]+&)*q=([^&]+)' }
        @{ E='YouTube';    P='youtube\.com/results\?(?:[^&]+&)*search_query=([^&]+)' }
        @{ E='Yahoo';      P='search\.yahoo\.com/search\?(?:[^&]+&)*p=([^&]+)' }
    )
    foreach ($u in $uniq) {
        foreach ($se in $searchEnginePatterns) {
            if ($u.URL -match $se.P) {
                try { $q = [Uri]::UnescapeDataString($Matches[1] -replace '\+',' ') } catch { $q = $Matches[1] }
                $searchQueries.Add([PSCustomObject]@{ Engine=$se.E; Query=$q; Browser=$u.Browser; URL=$u.URL })
            }
        }
    }

    $script:Report["BrowserHistory"]  = $uniq
    $script:Report["TopDomainsList"]  = $topDomainsList
    $script:Report["TopIPsList"]      = $topIPsList
    $script:Report["SearchQueries"]   = $searchQueries
    $uniq           | Export-Csv "$($script:OutDir)\BrowserHistory\all_browser_urls.csv" -NoTypeInformation
    $topDomainsList | Export-Csv "$($script:OutDir)\BrowserHistory\top_domains.csv"      -NoTypeInformation
    $topIPsList     | Export-Csv "$($script:OutDir)\BrowserHistory\top_ips_visited.csv"  -NoTypeInformation
    $searchQueries  | Export-Csv "$($script:OutDir)\BrowserHistory\search_queries.csv"   -NoTypeInformation
    Write-Good "Browser: $($uniq.Count) URLs | Domains: $($topDomainsList.Count) | IPs: $($topIPsList.Count) | Searches: $($searchQueries.Count)"
}

# ===========================================================
#  MODULE 6 -- NETWORK ARTIFACTS
# ===========================================================
function Get-NetworkArtifacts {
    Write-Step "Collecting network artifacts..."

    $netstat = Get-NetTCPConnection |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess,
            @{N="ProcessName";E={ (Get-Process -Id $_.OwningProcess -EA 0).ProcessName }}
    $script:Report["ActiveConnections"] = $netstat
    $netstat | Export-Csv "$($script:OutDir)\Network\active_connections.csv" -NoTypeInformation

    $arp = Get-NetNeighbor | Select-Object IPAddress, LinkLayerAddress, State, InterfaceAlias
    $script:Report["ARPCache"] = $arp
    $arp | Export-Csv "$($script:OutDir)\Network\arp_cache.csv" -NoTypeInformation

    $dns = Get-DnsClientCache | Select-Object Entry, RecordName, RecordType, Data, TimeToLive
    $script:Report["DNSCache"] = $dns
    $dns | Export-Csv "$($script:OutDir)\Network\dns_cache.csv" -NoTypeInformation

    # Get currently connected Wi-Fi
    $connectedSSID = ''
    try {
        $connRaw = netsh wlan show interfaces 2>$null
        $connM   = [regex]::Match(($connRaw -join ' '), 'SSID\s*:\s+(\S[^\r\n]+)')
        if ($connM.Success) { $connectedSSID = $connM.Groups[1].Value.Trim() }
    } catch {}

    $wifiRaw     = netsh wlan show profiles 2>$null
    $wifiDetails = [regex]::Matches($wifiRaw, 'All User Profile\s*:\s*(.+)') | ForEach-Object {
        $ssid   = $_.Groups[1].Value.Trim()
        $detail = (netsh wlan show profile name="$ssid" key=clear 2>$null) -join ' '

        # Parse each field cleanly
        $extract = { param($pat) $m = [regex]::Match($detail, $pat); if($m.Success){$m.Groups[1].Value.Trim()}else{''} }

        $psk      = & $extract 'Key Content\s*:\s*([^\s/][^\s]*)'
        $auth     = & $extract 'Authentication\s*:\s*([A-Za-z0-9_\-]+)'
        $cipher   = & $extract 'Cipher\s*:\s*([A-Za-z0-9_\-]+)'
        $connMode = & $extract 'Connection mode\s*:\s*([^\r\n]+)'
        $cost     = & $extract 'Cost\s*:\s*([^\r\n]+)'

        [PSCustomObject]@{
            Connected    = if ($ssid -eq $connectedSSID) { 'YES (active)' } else { 'No' }
            SSID         = $ssid
            Password     = if ($psk) { $psk } else { '(WPA-Enterprise / no key)' }
            Security     = if ($auth) { "$auth / $cipher" } else { 'Unknown' }
            ConnMode     = $connMode
            Cost         = $cost
        }
    }
    $script:Report["WiFiProfiles"] = $wifiDetails
    $wifiDetails | Export-Csv "$($script:OutDir)\Network\wifi_profiles.csv" -NoTypeInformation

    $script:Report["NetworkAdapters"] = Get-NetIPAddress |
        Select-Object InterfaceAlias, AddressFamily, IPAddress, PrefixLength
    $hostsRaw = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -EA 0
    $script:Report["HostsFile"] = $hostsRaw
    $hostsRaw | Out-File "$($script:OutDir)\Network\hosts_file.txt"
    $shares = Get-SmbShare | Select-Object Name, Path, Description
    $script:Report["SharedFolders"] = $shares
    $shares | Export-Csv "$($script:OutDir)\Network\shared_folders.csv" -NoTypeInformation

    Write-Good "Network artifacts collected."
}

# ===========================================================
#  MODULE 7 -- RECENT ACTIVITY
# ===========================================================
function Get-RecentActivity {
    Write-Step "Collecting recent activity..."

    $sh = New-Object -ComObject WScript.Shell
    $recentFiles = Get-ChildItem "$env:APPDATA\Microsoft\Windows\Recent" -Filter '*.lnk' -EA 0 |
        Sort-Object LastWriteTime -Descending | Select-Object -First 200 |
        ForEach-Object {
            try {
                $lnk = $sh.CreateShortcut($_.FullName)
                [PSCustomObject]@{
                    Name     = $_.BaseName
                    Target   = $lnk.TargetPath
                    Accessed = $_.LastWriteTime
                }
            } catch { $null }
        } | Where-Object { $_ }
    $script:Report["RecentFiles"] = $recentFiles
    $recentFiles | Export-Csv "$($script:OutDir)\Artifacts\recent_files.csv" -NoTypeInformation

    $prefetch = Get-ChildItem "$env:SystemRoot\Prefetch" -Filter '*.pf' -EA 0 |
        Sort-Object LastWriteTime -Descending | Select-Object -First 100 |
        Select-Object Name, LastWriteTime, Length
    $script:Report["Prefetch"] = $prefetch
    $prefetch | Export-Csv "$($script:OutDir)\Artifacts\prefetch.csv" -NoTypeInformation

    $rmObj = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -EA 0
    $runMRU = if ($rmObj) {
        $rmObj.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } |
            ForEach-Object { [PSCustomObject]@{ Entry = $_.Name; Value = $_.Value } }
    }
    $script:Report["RunMRU"] = $runMRU
    $runMRU | Export-Csv "$($script:OutDir)\Artifacts\run_mru.csv" -NoTypeInformation -EA 0

    $tpObj = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths' -EA 0
    $typedPaths = if ($tpObj) {
        $tpObj.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } |
            ForEach-Object { [PSCustomObject]@{ Entry = $_.Name; Path = $_.Value } }
    }
    $script:Report["TypedPaths"] = $typedPaths

    $script:Report["JumpLists"] = Get-ChildItem "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations" -EA 0 |
        Select-Object Name, LastWriteTime, Length

    Write-Good "Recent activity: $(@($recentFiles).Count) LNK | $(@($prefetch).Count) prefetch"
}

# ===========================================================
#  MODULE 8 -- PROCESSES, TASKS, SOFTWARE
# ===========================================================
function Get-SystemArtifacts {
    Write-Step "Collecting system artifacts..."

    $procs = Get-Process | Select-Object Id, Name, CPU, WorkingSet,
        @{N="Path";E={$_.Path}},
        @{N="SHA256";E={
            if ($_.Path -and (Test-Path $_.Path)) {
                (Get-FileHash $_.Path -Algorithm SHA256 -EA 0).Hash
            }
        }},
        @{N="StartTime";E={"$($_.StartTime)"}},
        Company, Description, ProductVersion
    $script:Report["RunningProcesses"] = $procs
    $procs | Export-Csv "$($script:OutDir)\System\running_processes.csv" -NoTypeInformation

    $tasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } |
        Select-Object TaskName, TaskPath, State,
            @{N="Actions";E={ ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ' }},
            @{N="Triggers";E={ ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join '; ' }}
    $script:Report["ScheduledTasks"] = $tasks
    $tasks | Export-Csv "$($script:OutDir)\System\scheduled_tasks.csv" -NoTypeInformation

    $startupKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    $startup = foreach ($key in $startupKeys) {
        if (Test-Path $key) {
            $p = Get-ItemProperty $key -EA 0
            if ($p) {
                $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } |
                    ForEach-Object { [PSCustomObject]@{ Key = $key; Name = $_.Name; Value = $_.Value } }
            }
        }
    }
    $script:Report["StartupItems"] = $startup
    $startup | Export-Csv "$($script:OutDir)\System\startup_items.csv" -NoTypeInformation

    $software = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    ) | ForEach-Object { Get-ItemProperty $_ -EA 0 } |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation |
        Where-Object { $_.DisplayName } | Sort-Object DisplayName
    $script:Report["InstalledSoftware"] = $software
    $software | Export-Csv "$($script:OutDir)\System\installed_software.csv" -NoTypeInformation

    $script:Report["Services"] = Get-Service |
        Select-Object Name, DisplayName, Status, StartType | Sort-Object Status
    $script:Report["Services"] | Export-Csv "$($script:OutDir)\System\services.csv" -NoTypeInformation

    # ---- Uninstalled Applications (from event log) ----
    Write-Step "Collecting uninstalled apps history..."
    $uninstallEvents = [System.Collections.Generic.List[PSObject]]::new()
    # Event 11707 = install success, 11724 = uninstall success (Windows Installer log)
    Get-WinEvent -FilterHashtable @{ LogName='Application'; Id=@(11724,1034) } -MaxEvents 500 -EA 0 |
        ForEach-Object {
            $msg = $_.Message
            $name = if ($msg -match 'product\s+(.+?)\s+--') { $Matches[1] } `
                    elseif ($msg -match '"([^"]{3,80})"') { $Matches[1] } else { $msg.Substring(0,[Math]::Min(60,$msg.Length)) }
            $uninstallEvents.Add([PSCustomObject]@{
                Time        = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                Application = $name.Trim()
                EventID     = $_.Id
                Action      = if ($_.Id -eq 11724 -or $_.Id -eq 1034) { 'Uninstalled' } else { 'Changed' }
                Source      = 'Application EventLog'
            })
        }
    # Also mine the MUI cache (tracks all executables ever run, even after deletion)
    $muiCache = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    $muiApps  = [System.Collections.Generic.List[PSObject]]::new()
    if (Test-Path $muiCache) {
        $muiProps = Get-ItemProperty $muiCache -EA 0
        if ($muiProps) {
            $muiProps.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' -and $_.Name -match '\.(exe|msi)' } |
                ForEach-Object {
                    $muiApps.Add([PSCustomObject]@{
                        ExecutablePath = ($_.Name -replace '\.FriendlyAppName$','')
                        FriendlyName   = $_.Value
                        Note           = 'Was executed (may now be uninstalled)'
                    })
                }
        }
    }
    $script:Report["UninstalledApps"] = $uninstallEvents
    $script:Report["MUICache"]        = $muiApps
    $uninstallEvents | Export-Csv "$($script:OutDir)\System\uninstalled_apps.csv" -NoTypeInformation -EA 0
    $muiApps         | Export-Csv "$($script:OutDir)\System\mui_cache_apps.csv"   -NoTypeInformation -EA 0
    Write-Good "Uninstalled apps: $($uninstallEvents.Count) events | MUI cache: $($muiApps.Count) executables"

    # ---- Recently Deleted Files (Recycle Bin) ----
    Write-Step "Collecting Recycle Bin / recently deleted files..."
    $deletedFiles = [System.Collections.Generic.List[PSObject]]::new()
    # Read $Recycle.Bin on all known drives
    $allDrives = (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' }).Root
    foreach ($drv in $allDrives) {
        $rbPath = Join-Path $drv '$Recycle.Bin'
        if (-not (Test-Path $rbPath)) { continue }
        # Each user SID has a subfolder; $I files contain original path + delete time
        Get-ChildItem $rbPath -Recurse -Filter '$I*' -EA 0 | ForEach-Object {
            try {
                $iFile  = $_.FullName
                $bytes  = [IO.File]::ReadAllBytes($iFile)
                if ($bytes.Length -lt 28) { return }
                # Bytes 0-7: version; 8-15: file size; 16-23: delete timestamp (FILETIME)
                $ft     = [BitConverter]::ToInt64($bytes, 16)
                $dt     = if ($ft -gt 0) { [datetime]::FromFileTime($ft).ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
                $sz     = [BitConverter]::ToInt64($bytes, 8)
                # Original path starts at byte 28 (UTF-16LE)
                $pathBytes = $bytes[28..($bytes.Length-1)]
                $origPath  = [Text.Encoding]::Unicode.GetString($pathBytes).TrimEnd([char]0)
                $dFile     = $_.FullName -replace '\$I','\$R'   # matching $R file (actual data)
                $dataExists= Test-Path $dFile
                $deletedFiles.Add([PSCustomObject]@{
                    DeletedAt    = $dt
                    OriginalPath = $origPath
                    OriginalName = [IO.Path]::GetFileName($origPath)
                    Extension    = [IO.Path]::GetExtension($origPath)
                    SizeBytes    = $sz
                    SizeKB       = [math]::Round($sz/1KB,1)
                    DataStillInBin = $dataExists
                    Drive        = $drv
                    IFilePath    = $iFile
                })
            } catch {}
        }
    }
    # Also check event log 4663 for file deletions if auditing enabled
    $delEvents = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4660 } -MaxEvents 200 -EA 0 |
        ForEach-Object {
            $xml   = [Xml]$_.ToXml()
            $nodes = $xml.Event.EventData.Data
            [PSCustomObject]@{
                Time       = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                User       = ($nodes | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
                ObjectName = ($nodes | Where-Object { $_.Name -eq 'ObjectName' }).'#text'
                Source     = 'Security EventLog (4660)'
            }
        }
    $script:Report["DeletedFiles"]  = $deletedFiles
    $script:Report["DeletedEvents"] = $delEvents
    $deletedFiles | Export-Csv "$($script:OutDir)\System\recycle_bin.csv"    -NoTypeInformation -EA 0
    $delEvents    | Export-Csv "$($script:OutDir)\System\deleted_events.csv" -NoTypeInformation -EA 0
    Write-Good "Recycle Bin: $($deletedFiles.Count) deleted files | Delete events: $(@($delEvents).Count)"

    Write-Good "System artifacts collected."
}

# ===========================================================
#  MODULE 9 -- EVENT LOGS
# ===========================================================
function Get-EventLogAnalysis {
    Write-Step "Analysing event logs (this may take a moment on long-running systems)..."

    # ---- Auto-enable audit policy so future runs collect data ----
    Write-Host "    [>] Checking audit policy..." -ForegroundColor DarkGray
    $auditInfo = [System.Collections.Generic.List[PSObject]]::new()
    try {
        $auditOutput = auditpol /get /category:* 2>$null
        if ($auditOutput) {
            $auditOutput | Where-Object { $_ -match '\S' } | ForEach-Object {
                $auditInfo.Add([PSCustomObject]@{ Setting = $_.Trim() })
            }
        }
        # Enable key audit categories if running as admin (silently)
        auditpol /set /subcategory:"Logon" /success:enable /failure:enable 2>$null | Out-Null
        auditpol /set /subcategory:"Logoff" /success:enable 2>$null | Out-Null
        auditpol /set /subcategory:"Process Creation" /success:enable 2>$null | Out-Null
        auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable 2>$null | Out-Null
        auditpol /set /subcategory:"Account Management" /success:enable /failure:enable 2>$null | Out-Null
        Write-Host "    [>] Audit policy updated for future log collection." -ForegroundColor DarkGray
    } catch {}
    $script:Report["AuditPolicy"] = $auditInfo

    # ---- Helper: safely query Security log with fallback ----
    function Get-SecEvents {
        param([int[]]$Ids, [int]$Max = 500)
        try {
            $result = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $Ids } -MaxEvents $Max -EA Stop
            return $result
        } catch [System.UnauthorizedAccessException] {
            Write-Warn "Security log: Access Denied -- run as Administrator"
            return @()
        } catch {
            # Log may be empty or IDs not found
            return @()
        }
    }

    # ======================================================
    #  LOGON / LOGOFF EVENTS (4624, 4625, 4634, 4647)
    # ======================================================
    Write-Host "    [>] Reading logon events..." -ForegroundColor DarkGray
    $logonEvents = Get-SecEvents -Ids @(4624,4625,4634,4647) -Max 1000 | ForEach-Object {
        $xml   = [Xml]$_.ToXml()
        $nodes = $xml.Event.EventData.Data
        [PSCustomObject]@{
            Time        = "$($_.TimeCreated)"
            EventID     = $_.Id
            Description = switch ($_.Id) {
                4624 { 'Logon' }; 4625 { 'Failed Logon' }
                4634 { 'Logoff' }; 4647 { 'User Logoff' }; default { 'Other' }
            }
            Username    = ($nodes | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
            Domain      = ($nodes | Where-Object { $_.Name -eq 'TargetDomainName' }).'#text'
            LogonType   = ($nodes | Where-Object { $_.Name -eq 'LogonType' }).'#text'
            SourceIP    = ($nodes | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
            WorkStation = ($nodes | Where-Object { $_.Name -eq 'WorkstationName' }).'#text'
        }
    }

    # Fallback: if Security log empty, try reading classic Application log for login hints
    if (-not $logonEvents) {
        Write-Warn "Security log empty or inaccessible. Trying System log for logon hints..."
        $logonEvents = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(7001,7002) } -MaxEvents 200 -EA 0 |
            ForEach-Object {
                [PSCustomObject]@{
                    Time        = "$($_.TimeCreated)"
                    EventID     = $_.Id
                    Description = if ($_.Id -eq 7001) { 'User Logon (Winlogon)' } else { 'User Logoff (Winlogon)' }
                    Username    = [regex]::Match($_.Message,'S-\d-\d-\d+-\d+-\d+-\d+-\d+').Value
                    Domain      = ''
                    LogonType   = ''
                    SourceIP    = ''
                    WorkStation = $env:COMPUTERNAME
                }
            }
    }
    $script:Report["LogonEvents"] = $logonEvents
    $logonEvents | Export-Csv "$($script:OutDir)\System\logon_events.csv" -NoTypeInformation
    Write-Good "Logon events: $(@($logonEvents).Count)"

    # ======================================================
    #  ACCOUNT MANAGEMENT (4720, 4722, 4724, 4726, 4738, 4740)
    # ======================================================
    Write-Host "    [>] Reading account management events..." -ForegroundColor DarkGray
    $accountEvents = Get-SecEvents -Ids @(4720,4722,4724,4726,4738,4740) -Max 200 | ForEach-Object {
        $xml   = [Xml]$_.ToXml()
        $nodes = $xml.Event.EventData.Data
        [PSCustomObject]@{
            Time        = "$($_.TimeCreated)"
            EventID     = $_.Id
            Description = switch ($_.Id) {
                4720 { 'Account Created' }; 4722 { 'Account Enabled' }
                4724 { 'Password Reset Attempt' }; 4726 { 'Account Deleted' }
                4738 { 'Account Changed' }; 4740 { 'Account Locked Out' }; default { 'Other' }
            }
            TargetUser  = ($nodes | Where-Object { $_.Name -eq 'TargetUserName' }).'#text'
            SubjectUser = ($nodes | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
        }
    }
    $script:Report["AccountEvents"] = $accountEvents
    $accountEvents | Export-Csv "$($script:OutDir)\System\account_events.csv" -NoTypeInformation -EA 0
    Write-Good "Account events: $(@($accountEvents).Count)"

    # ======================================================
    #  PROCESS CREATION (4688) -- requires audit policy
    # ======================================================
    Write-Host "    [>] Reading process creation events..." -ForegroundColor DarkGray
    $processCreate = Get-SecEvents -Ids @(4688) -Max 500 | ForEach-Object {
        $xml   = [Xml]$_.ToXml()
        $nodes = $xml.Event.EventData.Data
        [PSCustomObject]@{
            Time        = "$($_.TimeCreated)"
            NewProcess  = ($nodes | Where-Object { $_.Name -eq 'NewProcessName' }).'#text'
            CommandLine = ($nodes | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
            Creator     = ($nodes | Where-Object { $_.Name -eq 'ParentProcessName' }).'#text'
            User        = ($nodes | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
        }
    }

    # Fallback for process creation: PowerShell history file
    if (-not $processCreate) {
        Write-Host "    [>] Event 4688 empty -- collecting PowerShell history as fallback..." -ForegroundColor DarkGray
        $psHistFiles = Get-ChildItem "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine" -Filter '*.txt' -EA 0
        $psHistEntries = $psHistFiles | ForEach-Object {
            Get-Content $_.FullName -EA 0 | ForEach-Object {
                [PSCustomObject]@{
                    Time        = $psHistFiles.LastWriteTime
                    NewProcess  = 'powershell.exe'
                    CommandLine = $_
                    Creator     = 'PSReadLine History'
                    User        = $env:USERNAME
                }
            }
        }
        $processCreate = $psHistEntries
    }
    $script:Report["ProcessCreation"] = $processCreate
    $processCreate | Export-Csv "$($script:OutDir)\System\process_creation.csv" -NoTypeInformation -EA 0
    Write-Good "Process creation events: $(@($processCreate).Count)"

    # ======================================================
    #  POWERSHELL SCRIPT BLOCK LOGGING (4104)
    # ======================================================
    Write-Host "    [>] Reading PowerShell script block logs..." -ForegroundColor DarkGray
    $psBlocks = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104
    } -MaxEvents 200 -EA 0 | ForEach-Object {
        [PSCustomObject]@{
            Time    = "$($_.TimeCreated)"
            User    = $_.UserId
            Message = ($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(500,$_.Message.Length))
        }
    }
    $script:Report["PSScriptBlocks"] = $psBlocks
    $psBlocks | Export-Csv "$($script:OutDir)\System\ps_scriptblocks.csv" -NoTypeInformation -EA 0

    # ======================================================
    #  SYSTEM LOG -- Startup/Shutdown/Service failures
    # ======================================================
    Write-Host "    [>] Reading System log..." -ForegroundColor DarkGray
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName = 'System'; Id = @(6005,6006,6008,6009,6013,7034,7045,1074)
    } -MaxEvents 200 -EA 0 | ForEach-Object {
        [PSCustomObject]@{
            Time        = "$($_.TimeCreated)"
            EventID     = $_.Id
            Source      = $_.ProviderName
            Description = switch ($_.Id) {
                6005 { 'System Started (EventLog service)' }
                6006 { 'System Shutdown (clean)' }
                6008 { 'Unexpected Shutdown / Crash' }
                6009 { 'Windows Version at Boot' }
                6013 { 'System Uptime (seconds)' }
                7034 { 'Service Crashed' }
                7045 { 'New Service Installed' }
                1074 { 'System Shutdown / Restart initiated' }
                default { $_.Message -replace '\s+',' ' | ForEach-Object { if ($_.Length -gt 120) { $_.Substring(0,120) } else { $_ } } }
            }
            Detail      = ($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(200,$_.Message.Length))
        }
    }
    $script:Report["SystemEvents"] = $sysEvents
    $sysEvents | Export-Csv "$($script:OutDir)\System\system_events.csv" -NoTypeInformation -EA 0
    Write-Good "System events (startup/shutdown/crash): $(@($sysEvents).Count)"

    # ======================================================
    #  APPLICATION LOG -- errors and warnings
    # ======================================================
    Write-Host "    [>] Reading Application log..." -ForegroundColor DarkGray
    $appErrors = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = @(1,2) } -MaxEvents 100 -EA 0 |
        ForEach-Object {
            [PSCustomObject]@{
                Time    = "$($_.TimeCreated)"
                Level   = if ($_.Level -eq 1) { 'Critical' } else { 'Error' }
                Source  = $_.ProviderName
                EventID = $_.Id
                Message = ($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(300,$_.Message.Length))
            }
        }
    $script:Report["AppErrors"] = $appErrors
    $appErrors | Export-Csv "$($script:OutDir)\System\app_errors.csv" -NoTypeInformation -EA 0

    # ======================================================
    #  REMOVABLE STORAGE ACCESS AUDIT (4663) -- if enabled
    # ======================================================
    Write-Host "    [>] Checking removable storage audit events..." -ForegroundColor DarkGray
    $removableEvents = Get-SecEvents -Ids @(4663) -Max 200 | ForEach-Object {
        $xml   = [Xml]$_.ToXml()
        $nodes = $xml.Event.EventData.Data
        $obj   = ($nodes | Where-Object { $_.Name -eq 'ObjectName' }).'#text'
        # Only include if the object looks like a removable/USB path
        if ($obj -match '^[D-Zd-z]:\\|\\Device\\Harddisk') {
            [PSCustomObject]@{
                Time       = "$($_.TimeCreated)"
                User       = ($nodes | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
                File       = $obj
                AccessType = ($nodes | Where-Object { $_.Name -eq 'AccessList' }).'#text'
                Process    = ($nodes | Where-Object { $_.Name -eq 'ProcessName' }).'#text'
            }
        }
    } | Where-Object { $_ }
    $script:Report["RemovableStorageAccess"] = $removableEvents
    $removableEvents | Export-Csv "$($script:OutDir)\System\removable_storage_access.csv" -NoTypeInformation -EA 0
    if (@($removableEvents).Count -gt 0) {
        Write-Good "Removable storage access events: $(@($removableEvents).Count)"
    }

    # ======================================================
    #  KEYWORD MATCH on logon events
    # ======================================================
    foreach ($row in $logonEvents) {
        $rowText = "$($row.Username) $($row.SourceIP) $($row.WorkStation)"
        $kw = Test-AnyKeyword $rowText
        if ($kw) { Add-Hit $kw 'EventLog-Logon' 'Security EventLog' "Logon: $rowText at $($row.Time)" }
    }

    # ======================================================
    #  NOTICE: explain why logs may be empty
    # ======================================================
    $notice = ''
    if (@($logonEvents).Count -eq 0 -and @($processCreate).Count -eq 0) {
        $notice = 'NOTE: Event logs appear empty. This is usually because: (1) Windows audit policy was not enabled before this collection -- audit policy has now been enabled for future runs. (2) The Security event log was cleared. (3) Script was not run as Administrator.'
        Write-Warn $notice
    }
    $script:Report["EventLogNotice"] = $notice

    Write-Good "Event log analysis complete."
}


# ===========================================================
#  TIMING HELPERS
# ===========================================================
function Start-ModuleTiming {
    param([string]$Name)
    $t = Get-Date
    $script:ModuleTimings[$Name] = [PSCustomObject]@{
        Module    = $Name
        StartTime = $t.ToString('HH:mm:ss')
        EndTime   = ''
        Duration  = ''
    }
    Write-Host "  [>] $Name started at $($t.ToString('HH:mm:ss'))" -ForegroundColor DarkGray
}
function Stop-ModuleTiming {
    param([string]$Name)
    if ($script:ModuleTimings[$Name]) {
        $end = Get-Date
        $dur = $end - [datetime]$script:ModuleTimings[$Name].StartTime
        $script:ModuleTimings[$Name].EndTime = $end.ToString('HH:mm:ss')
        $script:ModuleTimings[$Name].Duration = "$([math]::Round($dur.TotalSeconds,1))s"
        Write-Host "  [T] $Name done in $($script:ModuleTimings[$Name].Duration)" -ForegroundColor DarkGray
    }
}

# ===========================================================
#  USER PROFILING ENGINE
# ===========================================================
function Get-UserProfile {
    Write-Step "Analysing user profile..."

    $scores = [ordered]@{
        Accountant    = 0
        Developer     = 0
        IT_Pro        = 0
        Student       = 0
        Gamer         = 0
        Designer      = 0
        Business_Exec = 0
        Cyber_Criminal= 0
        Spy           = 0
        General_User  = 10  # baseline
    }
    $evidence   = [System.Collections.Generic.List[string]]::new()
    $appUsage   = [ordered]@{}
    $topDomains = [ordered]@{}

    # ---- Installed Software scoring ----
    $sw = @($script:Report["InstalledSoftware"])
    $swNames = ($sw | ForEach-Object { "$($_.DisplayName) $($_.Publisher)" }) -join ' '

    $swRules = @(
        @{ Pattern='Tally|QuickBooks|Sage|MYOB|Xero|FreshBooks|GnuCash|Peachtree|Zoho Books|AccountEdge';   Cat='Accountant';     Pts=35; Msg='Accounting software detected' }
        @{ Pattern='Visual Studio|VS Code|PyCharm|IntelliJ|Eclipse|Xcode|Android Studio|Rider|CLion|GoLand'; Cat='Developer';      Pts=30; Msg='IDE/Development tools installed' }
        @{ Pattern='Git |GitHub|Node\.js|Python |Ruby |Rust |Go \d|Docker|Kubernetes|Postman|Insomnia';      Cat='Developer';      Pts=20; Msg='Developer tools detected' }
        @{ Pattern='Wireshark|Nmap|Metasploit|Kali|Burp Suite|Nessus|OpenVAS|Aircrack|John the Ripper';      Cat='Cyber_Criminal';  Pts=40; Msg='Penetration testing / hacking tools found' }
        @{ Pattern='Tor Browser|Tails|Whonix|ProtonVPN|Mullvad|ExpressVPN|NordVPN|Windscribe';               Cat='Spy';            Pts=25; Msg='Anonymisation tools installed' }
        @{ Pattern='Steam|Epic Games|GOG|Battle\.net|Origin|Ubisoft Connect|Xbox|Riot Games|GeForce Experience'; Cat='Gamer';       Pts=35; Msg='Gaming platforms installed' }
        @{ Pattern='Adobe Photoshop|Adobe Illustrator|Figma|Sketch|CorelDRAW|Canva|Affinity|DaVinci Resolve'; Cat='Designer';      Pts=35; Msg='Creative/Design software found' }
        @{ Pattern='Microsoft Teams|Zoom|Cisco Webex|Slack|Salesforce|SAP |Oracle |LinkedIn';                 Cat='Business_Exec'; Pts=20; Msg='Business communication tools installed' }
        @{ Pattern='VMware|VirtualBox|Hyper-V|PuTTY|WinSCP|MobaXterm|Proxmox|pfSense|Nagios|Zabbix';        Cat='IT_Pro';         Pts=30; Msg='Virtualisation/sysadmin tools found' }
        @{ Pattern='MATLAB|Mathematica|Wolfram|Jupyter|Anaconda|R Studio|SPSS|Stata|SAS |Maple';              Cat='Student';        Pts=25; Msg='Academic/research software detected' }
        @{ Pattern='Notepad\+\+|Sublime Text|Atom |Vim|Emacs|Gedit|TextMate';                                 Cat='Developer';      Pts=10; Msg='Code editors installed' }
    )
    foreach ($r in $swRules) {
        if ($swNames -match $r.Pattern) {
            $scores[$r.Cat] += $r.Pts
            $evidence.Add("[Software] $($r.Msg)")
        }
    }

    # ---- Prefetch (programs actually run) ----
    $pf = @($script:Report["Prefetch"])
    $pfNames = ($pf | ForEach-Object { $_.Name }) -join ' '
    if ($pfNames -match 'TALLY|QUICKBOOKS|SAGE')    { $scores['Accountant']     += 20; $evidence.Add('[Prefetch] Accounting app executed recently') }
    if ($pfNames -match 'CODE|PYCHARM|IDEA|ECLIPSE'){ $scores['Developer']      += 20; $evidence.Add('[Prefetch] IDE executed recently') }
    if ($pfNames -match 'STEAM|EPICGAMESLAUNCHER')  { $scores['Gamer']          += 20; $evidence.Add('[Prefetch] Gaming launcher executed recently') }
    if ($pfNames -match 'TOR|TOREXE|TORBROWSER')   { $scores['Spy']            += 30; $evidence.Add('[Prefetch] Tor Browser executed') }
    if ($pfNames -match 'WIRESHARK|NMAP|METASPLOIT'){ $scores['Cyber_Criminal'] += 30; $evidence.Add('[Prefetch] Hacking tool executed') }
    if ($pfNames -match 'OUTLOOK|TEAMS|ZOOM|WEBEX') { $scores['Business_Exec']  += 15; $evidence.Add('[Prefetch] Business comms tools used') }
    if ($pfNames -match 'WINRAR|7ZIP|VERACRYPT|AXCRYPT'){ $scores['Spy']        +=  8; $evidence.Add('[Prefetch] Encryption/archive tool used') }

    # Build top app usage from prefetch
    $pf | Select-Object -First 20 | ForEach-Object {
        $name = ($_.Name -replace '\.PF$','') -replace '-\w+$','' | ForEach-Object { $_.Substring(0,[Math]::Min(25,$_.Length)) }
        $appUsage[$name] = 1
    }

    # ---- Browser History analysis ----
    $urls = @($script:Report["BrowserHistory"])
    $domainCounts = @{}
    foreach ($u in $urls) {
        $m = [regex]::Match($u.URL, 'https?://(?:www\.)?([^/\?#:]+)')
        if ($m.Success) {
            $dom = $m.Groups[1].Value.ToLower()
            $domainCounts[$dom] = ($domainCounts[$dom] -as [int]) + 1
        }
    }
    # Sort by count
    $domainCounts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 |
        ForEach-Object { $topDomains[$_.Key] = $_.Value }

    $urlText = ($urls | ForEach-Object { $_.URL }) -join ' '

    $urlRules = @(
        @{ Pattern='github\.com|stackoverflow\.com|gitlab\.com|bitbucket\.org|npmjs\.com|pypi\.org|dev\.to|hackernoon';  Cat='Developer';      Pts=25; Msg='Developer communities in browser history' }
        @{ Pattern='tally\.in|quickbooks\.com|xero\.com|sage\.com|accounting|payroll|invoice|ledger|balance.sheet';      Cat='Accountant';      Pts=25; Msg='Accounting/finance sites visited' }
        @{ Pattern='udemy\.com|coursera\.org|khanacademy|edx\.org|pluralsight|linkedin\.com/learning|skillshare';        Cat='Student';         Pts=20; Msg='Online learning platforms visited' }
        @{ Pattern='steamcommunity|store\.steampowered|epicgames\.com|twitch\.tv/.*game|ign\.com|gamespot';               Cat='Gamer';           Pts=25; Msg='Gaming sites in browser history' }
        @{ Pattern='behance\.net|dribbble\.com|deviantart|99designs|adobe\.com/creative|figma\.com|canva\.com';          Cat='Designer';        Pts=20; Msg='Design portfolio/tool sites visited' }
        @{ Pattern='linkedin\.com|salesforce|crunchbase|bloomberg|wsj\.com|businessinsider|harvard.business';            Cat='Business_Exec';   Pts=20; Msg='Business/professional sites visited' }
        @{ Pattern='exploit-db|hackforums|nulled\.to|leakforums|intelx\.io|shodan\.io|censys\.io|pastebin';              Cat='Cyber_Criminal';  Pts=35; Msg='Hacker/exploit databases in history' }
        @{ Pattern='torproject|protonmail|tutanota|onion|i2p\.net|darkweb|deepweb|mullvad';                               Cat='Spy';             Pts=30; Msg='Anonymity/dark web sites visited' }
        @{ Pattern='\.edu|university|college|campus|student|scholarship|academic|thesis|dissertation';                    Cat='Student';         Pts=15; Msg='Educational domains in browser history' }
        @{ Pattern='ad\.microsoft|office\.com|sharepoint|confluence|jira|asana|monday\.com|trello';                      Cat='IT_Pro';          Pts=15; Msg='IT management tools in browser history' }
    )
    foreach ($r in $urlRules) {
        if ($urlText -match $r.Pattern) {
            $scores[$r.Cat] += $r.Pts
            $evidence.Add("[Browser] $($r.Msg)")
        }
    }

    # Excessive YouTube = entertainment
    $ytCount = ($urls | Where-Object { $_.URL -match 'youtube\.com' }).Count
    if ($ytCount -gt 100) { $evidence.Add("[Browser] Heavy YouTube usage ($ytCount visits)") }

    # ---- Running Processes ----
    $procs = @($script:Report["RunningProcesses"])
    $procNames = ($procs | ForEach-Object { $_.Name }) -join ' '
    if ($procNames -match 'tally|quickbooks')     { $scores['Accountant']     += 15 }
    if ($procNames -match 'code|devenv|pycharm')  { $scores['Developer']      += 15 }
    if ($procNames -match 'steam|epicgames')       { $scores['Gamer']          += 15 }
    if ($procNames -match 'tor|proxifier')         { $scores['Spy']            += 20 }
    if ($procNames -match 'photoshop|illustrator') { $scores['Designer']       += 15 }
    if ($procNames -match 'vmware|virtualbox|hyperv') { $scores['IT_Pro']      += 15 }

    # ---- Network activity (VPN, Tor exit nodes, unusual connections) ----
    $conns = @($script:Report["ActiveConnections"])
    $remoteIPs = ($conns | ForEach-Object { $_.RemoteAddress }) -join ' '
    if ($remoteIPs -match '10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.') {
        $scores['IT_Pro'] += 10; $evidence.Add('[Network] Active internal network connections (server activity)')
    }

    # ---- Logon timing analysis ----
    $logons = @($script:Report["LogonEvents"]) | Where-Object { $_.EventID -eq 4624 -and $_.LogonType -eq '2' }
    $oddHours = $logons | Where-Object {
        try { $h = ([datetime]$_.Time).Hour; $h -lt 6 -or $h -gt 22 } catch { $false }
    }
    if ($oddHours.Count -gt 5) {
        $scores['Spy'] += 15
        $evidence.Add("[Logon] Unusual-hours activity detected ($($oddHours.Count) logons outside 6am-10pm)")
    }

    # ---- Recent files analysis ----
    $recentFiles = @($script:Report["RecentFiles"])
    $recExt = ($recentFiles | ForEach-Object { [IO.Path]::GetExtension($_.Target) }) -join ' '
    if ($recExt -match '\.xlsx|\.xls|\.csv') { $scores['Accountant'] += 10 }
    if ($recExt -match '\.py|\.js|\.ts|\.java|\.cs|\.cpp|\.go|\.rs') { $scores['Developer'] += 10 }
    if ($recExt -match '\.psd|\.ai|\.xd|\.fig|\.sketch|\.blend') { $scores['Designer'] += 15 }
    if ($recExt -match '\.pdf|\.docx|\.pptx') {
        $scores['Student'] += 5
        $scores['Business_Exec'] += 5
    }

    # ---- Determine top profiles ----
    $sorted = $scores.GetEnumerator() | Sort-Object Value -Descending
    $top1   = $sorted | Select-Object -First 1
    $top2   = $sorted | Select-Object -Skip 1 -First 1
    $total  = ($scores.Values | Measure-Object -Sum).Sum
    if ($total -lt 1) { $total = 1 }

    $profileLabels = @{
        Accountant    = 'Accountant / Finance'
        Developer     = 'Software Developer'
        IT_Pro        = 'IT Professional / SysAdmin'
        Student       = 'Student / Researcher'
        Gamer         = 'Gamer'
        Designer      = 'Creative Designer'
        Business_Exec = 'Business Executive'
        Cyber_Criminal= 'Potential Cyber Criminal'
        Spy           = 'Covert / Spy Activity'
        General_User  = 'General User'
    }
    $profileIcons = @{
        Accountant    = 'ACCT'
        Developer     = 'DEV'
        IT_Pro        = 'IT'
        Student       = 'STU'
        Gamer         = 'GAM'
        Designer      = 'DES'
        Business_Exec = 'BIZ'
        Cyber_Criminal= 'HACK'
        Spy           = 'SPY'
        General_User  = 'USR'
    }

    $profileResult = [PSCustomObject]@{
        PrimaryProfile   = $profileLabels[$top1.Key]
        PrimaryKey       = $top1.Key
        PrimaryScore     = $top1.Value
        SecondaryProfile = $profileLabels[$top2.Key]
        SecondaryKey     = $top2.Key
        SecondaryScore   = $top2.Value
        AllScores        = $scores
        Evidence         = $evidence
        TopDomains       = $topDomains
        AppUsage         = $appUsage
        Icon             = $profileIcons[$top1.Key]
    }

    $script:Report["UserProfile"] = $profileResult
    Write-Good "Primary profile: $($profileResult.PrimaryProfile) (score: $($profileResult.PrimaryScore))"
    Write-Good "Secondary: $($profileResult.SecondaryProfile) (score: $($profileResult.SecondaryScore))"
}

# ===========================================================
#  HTML REPORT GENERATOR
# ===========================================================
function New-HTMLReport {
    Write-Step "Generating HTML report..."
    Add-Type -AssemblyName System.Web

    function HE { param($s) [Web.HttpUtility]::HtmlEncode("$s") }

    # Unique table ID counter
    $script:tableId = 0
    function Get-TableId { $script:tableId++; return "tbl$($script:tableId)" }

    function ConvertTo-HTMLTable {
        param($Data, [int]$MaxRows = 1000)
        if (-not $Data) { return "<p class='empty'>No data collected.</p>" }
        $arr = @($Data)
        if ($arr.Count -eq 0) { return "<p class='empty'>No data collected.</p>" }
        $rows   = $arr | Select-Object -First $MaxRows
        $tid    = Get-TableId
        $html   = "<div class='tbl-container'>"
        $html  += "<div class='tbl-toolbar'>"
        $html  += "<input type='text' class='tbl-filter' data-target='$tid' placeholder='Filter this table...' oninput='filterTable(this)'>"
        $html  += "<span class='tbl-count' id='cnt-$tid'>$($arr.Count) rows</span>"
        $html  += "</div>"
        $html  += "<div class='table-wrap'><table id='$tid'><thead><tr>"
        foreach ($col in $rows[0].PSObject.Properties.Name) { $html += "<th>$(HE $col)</th>" }
        $html  += "</tr></thead><tbody>"
        foreach ($row in $rows) {
            $html += "<tr>"
            foreach ($prop in $row.PSObject.Properties) {
                $html += "<td>$(HE $prop.Value)</td>"
            }
            $html += "</tr>"
        }
        $html += "</tbody></table></div>"
        if ($arr.Count -gt $MaxRows) {
            $html += "<p class='note'>Showing $MaxRows of $($arr.Count) rows. Full data in CSV.</p>"
        }
        $html += "</div>"
        return $html
    }

    $si      = $script:Report["SystemInfo"]
    $kw      = if ($script:KWList.Count -gt 0) { $script:KWList -join ', ' } else { 'None' }
    $hits    = $script:Hits.Count
    $ts      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $isAdmin = if ($si -and $si.IsAdmin) { 'YES (Administrator)' } else { 'NO -- limited data' }
    $osVal   = if ($si -and $si.OS) { HE $si.OS } else { 'N/A' }
    $compVal = if ($si -and $si.ComputerName) { HE $si.ComputerName } else { HE $env:COMPUTERNAME }
    $domVal  = if ($si -and $si.Domain) { HE $si.Domain } else { 'N/A' }

    $usbCnt  = if ($script:Report["USBHistory"])        { @($script:Report["USBHistory"].Devices).Count }        else { 0 }
    $rdpCnt  = if ($script:Report["RDPHistory"])        { @($script:Report["RDPHistory"].Connections).Count }    else { 0 }
    $rdpLCnt = if ($script:Report["RDPHistory"])        { @($script:Report["RDPHistory"].LogonEvents).Count }    else { 0 }
    $prCnt   = if ($script:Report["RunningProcesses"])  { @($script:Report["RunningProcesses"]).Count }          else { 0 }
    $tsCnt   = if ($script:Report["ScheduledTasks"])    { @($script:Report["ScheduledTasks"]).Count }            else { 0 }
    $netCnt  = if ($script:Report["ActiveConnections"]) { @($script:Report["ActiveConnections"]).Count }         else { 0 }
    $swCnt   = if ($script:Report["InstalledSoftware"]) { @($script:Report["InstalledSoftware"]).Count }         else { 0 }
    $logCnt  = if ($script:Report["LogonEvents"])       { @($script:Report["LogonEvents"]).Count }               else { 0 }

    # ---- Keyword search summary bar ----
    $kwSearchInfo = ''
    if ($script:Report["KeywordSearch"]) {
        $ks = $script:Report["KeywordSearch"]
        $kwSearchInfo = "<div class='search-summary'>" +
            "<span>Files scanned: <b>$($ks.TotalFiles)</b></span>" +
            "<span>Folders scanned: <b>$($ks.TotalFolders)</b></span>" +
            "<span>Drives: <b>$(HE $ks.DrivesSearched)</b></span>" +
            "<span>Output dirs excluded: <b>$($ks.ExcludedOutputDirs)</b></span>" +
            "<span>Large files skipped (&gt;$MaxFileSizeMB MB): <b>$($ks.SkippedLarge)</b></span>" +
            "<span>Duration: <b>$($ks.Duration)</b></span>" +
            "</div>"
    }

    # ---- Build hits table ----
    $hitTableId = Get-TableId
    $hitRows = ''
    foreach ($h in $script:Hits) {
        $typeClass = switch -Wildcard ($h.HitType) {
            'File-Name'   { 'ht-fname' }
            'Folder-Name' { 'ht-folder' }
            'Content-*'   { 'ht-content' }
            'Browser-URL' { 'ht-browser' }
            'USB-*'       { 'ht-usb' }
            'RDP-*'       { 'ht-rdp' }
            'EventLog-*'  { 'ht-event' }
            default       { 'ht-other' }
        }
        $hitRows += "<tr>"
        $hitRows += "<td><span class='kw'>$(HE $h.Keyword)</span></td>"
        $hitRows += "<td><span class='ht $typeClass'>$(HE $h.HitType)</span></td>"
        $hitRows += "<td class='mono'>$(HE $h.FileName)</td>"
        $hitRows += "<td class='mono'>$(HE $h.FilePath)</td>"
        $hitRows += "<td class='ctx'>$(HE $h.Context)</td>"
        $hitRows += "<td>$(HE $h.Time)</td>"
        $hitRows += "</tr>"
    }

    $hitsSection = ''
    if ($script:KWList.Count -gt 0) {
        if ($hits -gt 0) {
            $hitsSection = "<div class='alert danger'>$hits hit(s) found for: $(HE $kw)</div>"
            $hitsSection += $kwSearchInfo
            $hitsSection += "<div class='tbl-container'>"
            $hitsSection += "<div class='tbl-toolbar'>"
            $hitsSection += "<input type='text' class='tbl-filter' data-target='$hitTableId' placeholder='Filter keyword hits...' oninput='filterTable(this)'>"
            $hitsSection += "<span class='tbl-count' id='cnt-$hitTableId'>$hits rows</span>"
            $hitsSection += "</div>"
            $hitsSection += "<div class='table-wrap'><table id='$hitTableId'><thead><tr>"
            $hitsSection += "<th>Keyword</th><th>Hit Type</th><th>File Name</th><th>Full Path</th><th>Context / Match</th><th>Time</th>"
            $hitsSection += "</tr></thead><tbody>$hitRows</tbody></table></div></div>"
        } else {
            $hitsSection = "<div class='alert ok'>No hits found for: $(HE $kw)</div>"
            $hitsSection += $kwSearchInfo
        }
    } else {
        $hitsSection = "<div class='alert warn'>No keywords specified -- keyword search was skipped.</div>"
    }

    # ---- USB rows ----
    $usbDeviceId = Get-TableId
    $usbRows = ''
    if ($script:Report["USBHistory"] -and $script:Report["USBHistory"].Devices) {
        foreach ($u in $script:Report["USBHistory"].Devices) {
            $usbRows += "<tr><td>$(HE $u.FriendlyName)</td><td class='mono'>$(HE $u.SerialNumber)</td>"
            $usbRows += "<td>$(HE $u.DeviceType)</td><td>$(HE $u.FirstInstall)</td><td>$(HE $u.LastArrival)</td></tr>"
        }
    }
    $usbDeviceHtml = "<div class='tbl-container'>" +
        "<div class='tbl-toolbar'><input type='text' class='tbl-filter' data-target='$usbDeviceId' placeholder='Filter USB devices...' oninput='filterTable(this)'>" +
        "<span class='tbl-count' id='cnt-$usbDeviceId'>$usbCnt rows</span></div>" +
        "<div class='table-wrap'><table id='$usbDeviceId'><thead><tr>" +
        "<th>Device Name</th><th>Serial Number</th><th>Type</th><th>First Connected</th><th>Last Connected</th>" +
        "</tr></thead><tbody>$usbRows</tbody></table></div></div>"
    $usbLnkHtml = ConvertTo-HTMLTable $script:Report["USBHistory"].LNKonUSB

    # ---- RDP rows ----
    $rdpTableId = Get-TableId
    $rdpRows = ''
    if ($script:Report["RDPHistory"]) {
        foreach ($r in $script:Report["RDPHistory"].Connections) {
            $cls = if ($r.Direction -match 'Outbound') { 'dir-out' } else { 'dir-in' }
            $rdpRows += "<tr><td><span class='$cls'>$(HE $r.Direction)</span></td>"
            $rdpRows += "<td class='mono'>$(HE $r.ServerIP)</td><td>$(HE $r.Username)</td>"
            $rdpRows += "<td>$(HE $r.Source)</td><td>$(HE $r.Time)</td></tr>"
        }
        foreach ($r in ($script:Report["RDPHistory"].LogonEvents | Select-Object -First 200)) {
            $rdpRows += "<tr><td><span class='dir-in'>$(HE $r.Direction)</span></td>"
            $rdpRows += "<td class='mono'>$(HE $r.SourceIP)</td><td>$(HE $r.Username)</td>"
            $rdpRows += "<td>EventID $(HE $r.EventID)</td><td>$(HE $r.Time)</td></tr>"
        }
    }
    $rdpTotal = $rdpCnt + $rdpLCnt
    $rdpHtml = "<div class='tbl-container'>" +
        "<div class='tbl-toolbar'><input type='text' class='tbl-filter' data-target='$rdpTableId' placeholder='Filter RDP records...' oninput='filterTable(this)'>" +
        "<span class='tbl-count' id='cnt-$rdpTableId'>$rdpTotal rows</span></div>" +
        "<div class='table-wrap'><table id='$rdpTableId'><thead><tr>" +
        "<th>Direction</th><th>Server / IP</th><th>Username</th><th>Source</th><th>Time</th>" +
        "</tr></thead><tbody>$rdpRows</tbody></table></div></div>"

    # ---- System info rows ----
    $siRows = ''
    if ($si) {
        foreach ($kv in $si.GetEnumerator()) {
            $siRows += "<tr><td class='k'>$(HE $kv.Key)</td><td class='v'>$(HE $kv.Value)</td></tr>"
        }
    }

    $hostsLines = if ($script:Report["HostsFile"]) {
        ($script:Report["HostsFile"] | Where-Object { $_ -and $_ -notmatch '^#' -and $_.Trim() } |
            ForEach-Object { HE $_ }) -join '<br>'
    } else { '(default)' }

    $usbEventsHtml = ConvertTo-HTMLTable $script:Report["USBHistory"].Events
    $usbSetupHtml  = ConvertTo-HTMLTable $script:Report["USBHistory"].SetupLog
    $uHtml   = ConvertTo-HTMLTable $script:Report["LocalUsers"]
    $recHtml = ConvertTo-HTMLTable $script:Report["RecentFiles"]
    $pfHtml  = ConvertTo-HTMLTable $script:Report["Prefetch"]
    $nsHtml  = ConvertTo-HTMLTable $script:Report["ActiveConnections"]
    $arHtml  = ConvertTo-HTMLTable $script:Report["ARPCache"]
    $dnHtml  = ConvertTo-HTMLTable $script:Report["DNSCache"]
    $wfHtml  = ConvertTo-HTMLTable $script:Report["WiFiProfiles"]
    $prHtml  = ConvertTo-HTMLTable $script:Report["RunningProcesses"]
    $tkHtml  = ConvertTo-HTMLTable $script:Report["ScheduledTasks"]
    $suHtml  = ConvertTo-HTMLTable $script:Report["StartupItems"]
    $swHtml  = ConvertTo-HTMLTable $script:Report["InstalledSoftware"]
    $lgHtml  = ConvertTo-HTMLTable $script:Report["LogonEvents"]
    $acctHtml= ConvertTo-HTMLTable $script:Report["AccountEvents"]
    $pcHtml  = ConvertTo-HTMLTable $script:Report["ProcessCreation"]
    $psHtml  = ConvertTo-HTMLTable $script:Report["PSScriptBlocks"]
    $sysEvtHtml = ConvertTo-HTMLTable $script:Report["SystemEvents"]
    $appErrHtml = ConvertTo-HTMLTable $script:Report["AppErrors"]
    $remHtml = ConvertTo-HTMLTable $script:Report["RemovableStorageAccess"]
    $shHtml  = ConvertTo-HTMLTable $script:Report["SharedFolders"]
    $brHtml  = ConvertTo-HTMLTable ($script:Report["BrowserHistory"] | Select-Object -First 1000)
    $topDomHtml   = ConvertTo-HTMLTable $script:Report["TopDomainsList"]
    $topIPHtml    = ConvertTo-HTMLTable $script:Report["TopIPsList"]
    $srchHtml     = ConvertTo-HTMLTable ($script:Report["SearchQueries"] | Select-Object -First 500)
    $uninstHtml   = ConvertTo-HTMLTable $script:Report["UninstalledApps"]
    $muiHtml      = ConvertTo-HTMLTable ($script:Report["MUICache"] | Select-Object -First 200)
    $rbHtml       = ConvertTo-HTMLTable ($script:Report["DeletedFiles"] | Select-Object -First 500)
    $delEvtHtml   = ConvertTo-HTMLTable $script:Report["DeletedEvents"]
    $rmHtml  = ConvertTo-HTMLTable $script:Report["RunMRU"]
    $tpHtml  = ConvertTo-HTMLTable $script:Report["TypedPaths"]

    $evtNotice = $script:Report["EventLogNotice"]
    $evtNoticeHtml = if ($evtNotice) { "<div class='alert warn'>$([Web.HttpUtility]::HtmlEncode($evtNotice))</div>" } else { '' }

    $hitColor = if ($hits -gt 0) { 'var(--accent2)' } else { 'var(--ok)' }
    # ==== User Profile HTML ====
    $prof = $script:Report["UserProfile"]
    $profHTML = ''
    $radarHTML = ''
    $evidHTML  = ''
    $domHTML   = ''
    if ($prof) {
        $catColors = @{
            Accountant    = '#00d4ff'; Developer = '#39ff14'; IT_Pro = '#7c3aed'
            Student       = '#f59e0b'; Gamer     = '#ec4899'; Designer = '#06b6d4'
            Business_Exec = '#10b981'; Cyber_Criminal = '#ff3860'; Spy = '#6b7280'
            General_User  = '#94a3b8'
        }
        $catIcons = @{
            Accountant='[ACCT]'; Developer='[DEV]'; IT_Pro='[IT]'
            Student='[STU]'; Gamer='[GAM]'; Designer='[DES]'
            Business_Exec='[BIZ]'; Cyber_Criminal='[HACK]'; Spy='[SPY]'
            General_User='[USR]'
        }
        $priColor = if ($catColors[$prof.PrimaryKey]) { $catColors[$prof.PrimaryKey] } else { '#00d4ff' }
        $dangerKeys = @('Cyber_Criminal','Spy')
        $alertClass = if ($prof.PrimaryKey -in $dangerKeys) { 'alert danger' } else { 'alert ok' }

        # Profile card
        $profHTML = "<div class='$alertClass' style='margin-bottom:20px;font-size:14px'>"
        $profHTML += "<span style='font-family:Share Tech Mono,monospace;font-size:22px;color:$priColor'>"
        $profHTML += "$($catIcons[$prof.PrimaryKey]) $($prof.PrimaryProfile)</span><br>"
        $profHTML += "<span style='color:var(--text2)'>Secondary: $($prof.SecondaryProfile)</span>"
        $profHTML += "</div>"

        # Evidence list
        $evidHTML = "<ul style='list-style:none;padding:0'>"
        foreach ($ev in $prof.Evidence) {
            $evidHTML += "<li style='padding:4px 0;color:var(--text2);font-size:12px'><span style='color:var(--accent)'>+</span> $(HE $ev)</li>"
        }
        $evidHTML += "</ul>"
        if (-not $prof.Evidence.Count) { $evidHTML = "<p class='empty'>No specific indicators found.</p>" }

        # Radar / bar chart (SVG)
        $cats   = @('Accountant','Developer','IT_Pro','Student','Gamer','Designer','Business_Exec','Cyber_Criminal','Spy')
        $labels = @('Accountant','Developer','IT Pro','Student','Gamer','Designer','Business','CyberCrim','Spy')
        $maxScore = 80
        $barRows = ''
        for ($bi=0;$bi -lt $cats.Count;$bi++) {
            $cat   = $cats[$bi]
            $label = $labels[$bi]
            $val   = if ($prof.AllScores[$cat]) { $prof.AllScores[$cat] } else { 0 }
            $pct   = [Math]::Min(100, [Math]::Round($val / $maxScore * 100))
            $col   = if ($catColors[$cat]) { $catColors[$cat] } else { '#00d4ff' }
            $barRows += "<div style='display:flex;align-items:center;gap:10px;margin-bottom:8px'>"
            $barRows += "<span style='width:90px;font-size:11px;color:var(--text2);text-align:right;font-family:Share Tech Mono,monospace'>$label</span>"
            $barRows += "<div style='flex:1;background:var(--bg3);border-radius:3px;height:18px;border:1px solid var(--border)'>"
            $barRows += "<div style='height:100%;width:$($pct)%;background:$col;border-radius:3px;display:flex;align-items:center;padding-left:6px'>"
            $barRows += "<span style='font-size:10px;color:#000;font-weight:600'>$(if($val -gt 5){$val})</span></div></div>"
            $barRows += "<span style='width:30px;font-size:11px;color:$col;font-family:Share Tech Mono,monospace'>$val</span>"
            $barRows += "</div>"
        }
        $radarHTML = "<div style='max-width:700px'>$barRows</div>"

        # Top domains
        $domHTML = ''
        if ($prof.TopDomains.Count -gt 0) {
            $maxDom = ($prof.TopDomains.Values | Measure-Object -Maximum).Maximum
            if ($maxDom -lt 1) { $maxDom = 1 }
            foreach ($kv in ($prof.TopDomains.GetEnumerator() | Select-Object -First 10)) {
                $pct2 = [Math]::Round($kv.Value / $maxDom * 100)
                $domHTML += "<div style='display:flex;align-items:center;gap:8px;margin-bottom:6px'>"
                $domHTML += "<span style='width:180px;font-size:11px;color:var(--text2);font-family:Share Tech Mono,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'>$(HE $kv.Key)</span>"
                $domHTML += "<div style='flex:1;background:var(--bg3);border-radius:3px;height:14px;border:1px solid var(--border)'>"
                $domHTML += "<div style='height:100%;width:$($pct2)%;background:var(--accent);border-radius:3px;opacity:.7'></div></div>"
                $domHTML += "<span style='width:40px;font-size:10px;color:var(--text2)'>$($kv.Value)</span></div>"
            }
        } else { $domHTML = "<p class='empty'>No browser history collected.</p>" }
    } else {
        $profHTML = "<div class='alert warn'>User profile requires: System Info + Browser History + Processes + Prefetch modules.</div>"
    }

    # ==== Timing HTML ====
    $timingHTML = ''
    if ($script:ModuleTimings.Count -gt 0) {
        $timingHTML = "<div class='table-wrap'><table><thead><tr><th>Module</th><th>Start</th><th>End</th><th>Duration</th></tr></thead><tbody>"
        foreach ($t in $script:ModuleTimings.Values) {
            $timingHTML += "<tr><td>$(HE $t.Module)</td><td class='mono'>$(HE $t.StartTime)</td><td class='mono'>$(HE $t.EndTime)</td><td class='mono'>$(HE $t.Duration)</td></tr>"
        }
        $totalT = if ($script:RunStart) { [math]::Round(((Get-Date)-$script:RunStart).TotalMinutes,1) } else { '?' }
        $timingHTML += "<tr style='font-weight:600'><td>TOTAL</td><td class='mono'>$(if($script:RunStart){HE $script:RunStart.ToString('HH:mm:ss')}else{'?'})</td>"
        $timingHTML += "<td class='mono'>$((Get-Date).ToString('HH:mm:ss'))</td><td class='mono'>$totalT min</td></tr>"
        $timingHTML += "</tbody></table></div>"
    } else {
        $timingHTML = "<p class='empty'>Timing data not available (run all modules for timing).</p>"
    }



    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TriageX v3.0 - $compVal</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;400;600;700&display=swap');
:root{--bg:#080d18;--bg2:#0d1526;--bg3:#111d35;--bg4:#162240;--accent:#00d4ff;--accent2:#ff6b35;--accent3:#39ff14;--text:#c8d8f0;--text2:#7a95c0;--border:#1a2d50;--danger:#ff3860;--warn:#ffdd57;--ok:#23d160}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Exo 2',sans-serif;font-size:13px;min-height:100vh}

/* HEADER */
header{background:linear-gradient(135deg,#050a14,#0c1830 50%,#050a14);border-bottom:2px solid var(--accent);padding:24px 36px;position:relative;overflow:hidden}
header::before{content:'';position:absolute;inset:0;background:repeating-linear-gradient(0deg,transparent,transparent 48px,rgba(0,212,255,.02) 48px,rgba(0,212,255,.02) 49px),repeating-linear-gradient(90deg,transparent,transparent 48px,rgba(0,212,255,.02) 48px,rgba(0,212,255,.02) 49px);pointer-events:none}
.logo{font-family:'Share Tech Mono',monospace;font-size:28px;color:var(--accent);letter-spacing:6px;text-shadow:0 0 24px rgba(0,212,255,.6)}
.subtitle{color:var(--text2);margin-top:3px;letter-spacing:3px;font-size:10px;text-transform:uppercase}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin-top:20px}
.meta-card{background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:9px 13px;backdrop-filter:blur(4px)}
.meta-card .label{color:var(--text2);font-size:9px;text-transform:uppercase;letter-spacing:1.5px}
.meta-card .value{color:var(--accent);font-family:'Share Tech Mono',monospace;font-size:12px;margin-top:2px;word-break:break-all}

/* NAV */
nav{background:var(--bg2);border-bottom:1px solid var(--border);padding:0 36px;display:flex;gap:0;overflow-x:auto;position:sticky;top:0;z-index:100;scrollbar-width:thin}
nav a{color:var(--text2);text-decoration:none;padding:13px 15px;font-size:10px;letter-spacing:1.5px;text-transform:uppercase;border-bottom:2px solid transparent;transition:all .18s;white-space:nowrap;font-family:'Share Tech Mono',monospace}
nav a:hover,nav a.active{color:var(--accent);border-bottom-color:var(--accent);background:rgba(0,212,255,.04)}

/* MAIN */
main{padding:28px 36px;max-width:1700px;margin:0 auto}
section{margin-bottom:44px;scroll-margin-top:56px}
h2{font-family:'Share Tech Mono',monospace;color:var(--accent);font-size:14px;letter-spacing:3px;text-transform:uppercase;border-left:3px solid var(--accent);padding-left:12px;margin-bottom:18px}
h3{color:var(--text2);font-size:10px;text-transform:uppercase;letter-spacing:2px;margin:18px 0 8px;font-family:'Share Tech Mono',monospace;padding-left:4px}

/* STAT CARDS */
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin-bottom:28px}
.stat-card{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:18px;text-align:center;position:relative;overflow:hidden;transition:transform .15s,border-color .15s}
.stat-card:hover{transform:translateY(-2px);border-color:rgba(0,212,255,.3)}
.stat-card::after{content:'';position:absolute;bottom:0;left:0;right:0;height:3px}
.stat-card.blue::after{background:var(--accent)}.stat-card.orange::after{background:var(--accent2)}
.stat-card.green::after{background:var(--accent3)}.stat-card.red::after{background:var(--danger)}
.num{font-family:'Share Tech Mono',monospace;font-size:28px;color:var(--accent)}
.orange .num{color:var(--accent2)}.green .num{color:var(--accent3)}.red .num{color:var(--danger)}
.lbl{color:var(--text2);font-size:9px;text-transform:uppercase;letter-spacing:1.5px;margin-top:4px}

/* TABLE */
.tbl-container{margin-bottom:8px}
.tbl-toolbar{display:flex;align-items:center;gap:12px;margin-bottom:6px}
.tbl-filter{background:var(--bg3);border:1px solid var(--border);border-radius:5px;color:var(--text);font-family:'Share Tech Mono',monospace;font-size:11px;padding:6px 12px;outline:none;transition:border-color .2s;flex:1;max-width:400px}
.tbl-filter:focus{border-color:var(--accent);box-shadow:0 0 8px rgba(0,212,255,.2)}
.tbl-filter::placeholder{color:var(--text2)}
.tbl-count{color:var(--text2);font-family:'Share Tech Mono',monospace;font-size:11px;white-space:nowrap}
.table-wrap{overflow-x:auto;border-radius:6px;border:1px solid var(--border)}
table{width:100%;border-collapse:collapse}
thead{background:var(--bg3)}
th{color:var(--accent);font-family:'Share Tech Mono',monospace;font-size:10px;letter-spacing:1px;text-transform:uppercase;padding:9px 12px;text-align:left;border-bottom:1px solid var(--border);white-space:nowrap;cursor:pointer;user-select:none}
th:hover{color:var(--text);background:rgba(0,212,255,.08)}
td{padding:7px 12px;border-bottom:1px solid rgba(26,45,80,.5);vertical-align:top;color:var(--text);font-size:12px}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(0,212,255,.04)}
tr.hidden{display:none}
td.mono{font-family:'Share Tech Mono',monospace;font-size:11px;word-break:break-all;max-width:300px}
td.ctx{max-width:350px;color:var(--text2);font-size:11px;word-break:break-word}
td.k{color:var(--text2);font-size:10px;text-transform:uppercase;white-space:nowrap;font-family:'Share Tech Mono',monospace;width:160px}
td.v{font-family:'Share Tech Mono',monospace;color:var(--accent);font-size:11px}
.note{color:var(--text2);font-size:11px;padding:7px 12px;font-style:italic}
.empty{color:var(--text2);font-style:italic;padding:20px;text-align:center;border:1px solid var(--border);border-radius:6px;background:var(--bg3)}

/* ALERTS */
.alert{border-radius:6px;padding:12px 16px;margin-bottom:12px;border:1px solid;font-size:12px}
.alert.danger{background:rgba(255,56,96,.1);border-color:rgba(255,56,96,.3);color:#ff9aaf}
.alert.warn{background:rgba(255,221,87,.1);border-color:rgba(255,221,87,.3);color:#ffe97d}
.alert.ok{background:rgba(35,209,96,.1);border-color:rgba(35,209,96,.3);color:#71efab}

/* SEARCH SUMMARY */
.search-summary{display:flex;gap:20px;flex-wrap:wrap;background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:10px 16px;margin-bottom:12px;font-size:11px;color:var(--text2)}
.search-summary b{color:var(--accent);font-family:'Share Tech Mono',monospace}

/* BADGES */
.kw{background:rgba(255,107,53,.2);color:var(--accent2);border:1px solid rgba(255,107,53,.4);border-radius:4px;padding:2px 7px;font-family:'Share Tech Mono',monospace;font-size:10px;white-space:nowrap}
.ht{border-radius:4px;padding:2px 7px;font-size:10px;font-family:'Share Tech Mono',monospace;white-space:nowrap}
.ht-fname{background:rgba(0,212,255,.15);color:var(--accent)}
.ht-folder{background:rgba(255,221,87,.15);color:#ffe97d}
.ht-content{background:rgba(57,255,20,.12);color:var(--accent3)}
.ht-browser{background:rgba(128,0,255,.15);color:#c084fc}
.ht-usb{background:rgba(255,107,53,.15);color:var(--accent2)}
.ht-rdp{background:rgba(255,56,96,.15);color:var(--danger)}
.ht-event{background:rgba(251,146,60,.15);color:#fb923c}
.ht-other{background:rgba(255,255,255,.08);color:var(--text)}
.dir-out{background:rgba(0,212,255,.15);color:var(--accent);border-radius:4px;padding:2px 7px;font-size:10px;font-family:'Share Tech Mono',monospace}
.dir-in{background:rgba(255,56,96,.15);color:var(--danger);border-radius:4px;padding:2px 7px;font-size:10px;font-family:'Share Tech Mono',monospace}
.si-table{width:100%;border-collapse:collapse;background:var(--bg3);border-radius:8px;overflow:hidden;border:1px solid var(--border)}
.si-table tr:hover td{background:rgba(0,212,255,.04)}
.si-table td{padding:7px 13px;border-bottom:1px solid var(--border)}
.si-table tr:last-child td{border-bottom:none}
.hosts-box{font-family:'Share Tech Mono',monospace;font-size:11px;color:var(--accent3);background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:12px 16px;line-height:2}

/* FOOTER */
footer{text-align:center;padding:28px;color:var(--text2);font-size:10px;border-top:1px solid var(--border);margin-top:44px;font-family:'Share Tech Mono',monospace}
</style>
</head>
<body>
<header>
  <div class="logo">TRIAGEX</div>
  <div class="subtitle">Advanced Forensic Triage Report  v3.0</div>
  <div class="meta-grid">
    <div class="meta-card"><div class="label">Host</div><div class="value">$compVal</div></div>
    <div class="meta-card"><div class="label">Domain</div><div class="value">$domVal</div></div>
    <div class="meta-card"><div class="label">OS</div><div class="value">$osVal</div></div>
    <div class="meta-card"><div class="label">Collection Time</div><div class="value">$ts</div></div>
    <div class="meta-card"><div class="label">Investigator</div><div class="value">$(HE $env:USERNAME)</div></div>
    <div class="meta-card"><div class="label">Admin Rights</div><div class="value">$isAdmin</div></div>
    <div class="meta-card"><div class="label">Keywords</div><div class="value">$(HE $kw)</div></div>
    <div class="meta-card"><div class="label">Keyword Hits</div><div class="value" style="color:$hitColor">$hits</div></div>
  </div>
</header>

<nav>
  <a href="#overview">Overview</a>
  <a href="#profile">User Profile</a>
  <a href="#keywords">Keyword Hits</a>
  <a href="#sysinfo">System</a>
  <a href="#users">Users</a>
  <a href="#usb">USB</a>
  <a href="#rdp">RDP</a>
  <a href="#browser">Browser</a>
  <a href="#searches">Searches &amp; IPs</a>
  <a href="#deleted">Deleted Data</a>
  <a href="#uninstalled">Uninstalled</a>
  <a href="#network">Network</a>
  <a href="#activity">Activity</a>
  <a href="#processes">Processes</a>
  <a href="#eventlog">Event Logs</a>
  <a href="#timing">Timing</a>
</nav>

<main>

<section id="overview">
  <h2>Overview</h2>
  <div class="stat-grid">
    <div class="stat-card $(if($hits -gt 0){'orange'}else{'green'})">
      <div class="num">$hits</div><div class="lbl">Keyword Hits</div></div>
    <div class="stat-card orange"><div class="num">$usbCnt</div><div class="lbl">USB Devices</div></div>
    <div class="stat-card red"><div class="num">$($rdpCnt + $rdpLCnt)</div><div class="lbl">RDP Records</div></div>
    <div class="stat-card blue"><div class="num">$netCnt</div><div class="lbl">Active Connections</div></div>
    <div class="stat-card green"><div class="num">$prCnt</div><div class="lbl">Running Processes</div></div>
    <div class="stat-card orange"><div class="num">$tsCnt</div><div class="lbl">Scheduled Tasks</div></div>
    <div class="stat-card blue"><div class="num">$swCnt</div><div class="lbl">Installed Software</div></div>
    <div class="stat-card blue"><div class="num">$logCnt</div><div class="lbl">Logon Events</div></div>
  </div>
</section>


<section id="profile">
  <h2>User Profile Analysis</h2>
  $profHTML
  <h3>Category Scores</h3>
  $radarHTML
  <h3>Evidence Points</h3>
  $evidHTML
  <h3>Top Browser Domains</h3>
  $domHTML
</section>

<section id="keywords">
  <h2>Keyword Search Results</h2>
  $hitsSection
</section>

<section id="sysinfo">
  <h2>System Information</h2>
  <table class="si-table"><tbody>$siRows</tbody></table>
</section>

<section id="users">
  <h2>User Accounts</h2>
  $uHtml
</section>

<section id="usb">
  <h2>USB / Pendrive History</h2>
  $(if ($usbCnt -gt 0) { "<div class='alert warn'>$usbCnt removable storage device(s) found in registry.</div>" })
  <h3>Devices (USBSTOR Registry -- all ControlSets)</h3>
  $usbDeviceHtml
  <h3>Files Accessed from Removable Drives (LNK shortcuts)</h3>
  $usbLnkHtml
  <h3>USB Plug/Unplug Events (Event Log)</h3>
  $usbEventsHtml
  <h3>SetupAPI Install Log (historical device installs)</h3>
  $usbSetupHtml
</section>

<section id="rdp">
  <h2>Remote Desktop (RDP) History</h2>
  $(if (($rdpCnt + $rdpLCnt) -gt 0) { "<div class='alert warn'>$($rdpCnt + $rdpLCnt) RDP record(s) found.</div>" })
  $rdpHtml
</section>

<section id="browser">
  <h2>Browser History</h2>
  $brHtml
</section>

<section id="searches">
  <h2>Top Search Queries</h2>
  <h3>Search Engine Queries (Google, Bing, YouTube etc.)</h3>
  $srchHtml
  <h3>Top Visited Domains</h3>
  $topDomHtml
  <h3>Direct IP Addresses Visited</h3>
  $topIPHtml
</section>

<section id="network">
  <h2>Network Artifacts</h2>
  <h3>Active TCP Connections</h3>$nsHtml
  <h3>ARP Cache</h3>$arHtml
  <h3>DNS Cache</h3>$dnHtml
  <h3>Wi-Fi Profiles</h3>$wfHtml
  <h3>Shared Folders</h3>$shHtml
  <h3>Hosts File (custom entries)</h3>
  <div class="hosts-box">$hostsLines</div>
</section>

<section id="activity">
  <h2>Recent Activity</h2>
  <h3>Recently Accessed Files (LNK)</h3>$recHtml
  <h3>Prefetch Files</h3>$pfHtml
  <h3>Win+R Run History</h3>$rmHtml
  <h3>Explorer Address Bar History</h3>$tpHtml
</section>

<section id="processes">
  <h2>Processes, Tasks and Software</h2>
  <h3>Running Processes (with SHA256)</h3>$prHtml
  <h3>Scheduled Tasks (Active)</h3>$tkHtml
  <h3>Startup Items (Registry)</h3>$suHtml
  <h3>Installed Software</h3>$swHtml
</section>

<section id="uninstalled">
  <h2>Uninstalled Applications</h2>
  <h3>Uninstall Events (Application Log)</h3>
  $uninstHtml
  <h3>MUI Cache (All Executables Ever Run)</h3>
  $muiHtml
</section>

<section id="deleted">
  <h2>Recently Deleted Data</h2>
  <h3>Recycle Bin Contents (All Drives)</h3>
  $rbHtml
  <h3>File Deletion Audit Events (Event 4660)</h3>
  $delEvtHtml
</section>

<section id="eventlog">
  <h2>Event Log Analysis</h2>
  $evtNoticeHtml
  <h3>Logon / Logoff Events (4624, 4625, 4634, 4647)</h3>$lgHtml
  <h3>Account Management (4720, 4726, 4738, 4740)</h3>$acctHtml
  <h3>Process Creation (Event 4688 / PS History fallback)</h3>$pcHtml
  <h3>PowerShell Script Block Log (4104)</h3>$psHtml
  <h3>System Startup / Shutdown / Crash Events</h3>$sysEvtHtml
  <h3>Application Errors and Criticals</h3>$appErrHtml
  <h3>Removable Storage File Access (Event 4663)</h3>$remHtml
</section>

<section id="timing">
  <h2>Collection Timing</h2>
  $timingHTML
</section>

</main>
<footer>
  TRIAGEX v3.0  |  Report: $ts  |  Host: $compVal  |  Investigator: $(HE $env:USERNAME)  |  Hits: $hits
</footer>

<script>
// ---- Live table filter ----
function filterTable(input) {
  var tid   = input.getAttribute('data-target');
  var tbl   = document.getElementById(tid);
  var cnt   = document.getElementById('cnt-' + tid);
  if (!tbl) return;
  var terms = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  var rows  = tbl.querySelectorAll('tbody tr');
  var vis   = 0;
  rows.forEach(function(row) {
    var text = row.textContent.toLowerCase();
    var show = terms.length === 0 || terms.every(function(t){ return text.indexOf(t) !== -1; });
    row.classList.toggle('hidden', !show);
    if (show) vis++;
  });
  if (cnt) cnt.textContent = vis + ' / ' + rows.length + ' rows';
}

// ---- Column sort ----
document.querySelectorAll('th').forEach(function(th) {
  th.addEventListener('click', function() {
    var tbl  = th.closest('table');
    var idx  = Array.prototype.indexOf.call(th.parentElement.children, th);
    var rows = Array.from(tbl.querySelectorAll('tbody tr'));
    var asc  = th.dataset.sort !== 'asc';
    tbl.querySelectorAll('th').forEach(function(t){ delete t.dataset.sort; t.style.color=''; });
    th.dataset.sort = asc ? 'asc' : 'desc';
    th.style.color  = 'var(--accent3)';
    rows.sort(function(a, b) {
      var av = (a.cells[idx] ? a.cells[idx].textContent : '').toLowerCase();
      var bv = (b.cells[idx] ? b.cells[idx].textContent : '').toLowerCase();
      return asc ? av.localeCompare(bv) : bv.localeCompare(av);
    });
    rows.forEach(function(r){ tbl.querySelector('tbody').appendChild(r); });
  });
});

// ---- Nav active on scroll ----
var secs = document.querySelectorAll('section[id]');
var navA = document.querySelectorAll('nav a');
var io   = new IntersectionObserver(function(es) {
  es.forEach(function(e) {
    if (e.isIntersecting) {
      navA.forEach(function(a) {
        a.classList.toggle('active', a.getAttribute('href') === '#' + e.target.id);
      });
    }
  });
}, {rootMargin:'-40% 0px -55% 0px'});
secs.forEach(function(s){ io.observe(s); });
</script>
</body>
</html>
"@

    $reportPath = "$($script:OutDir)\TriageX_Report.html"
    [IO.File]::WriteAllText($reportPath, $html, [Text.Encoding]::UTF8)
    Write-Good "HTML report: $reportPath"
    return $reportPath
}

# ===========================================================
#  MAIN
# ===========================================================
function Invoke-TriageX {
    Initialize-TriageX

    if ($Silent) {
        Get-SystemInfo; Invoke-KeywordSearch; Get-USBHistory; Get-RDPHistory
        Get-BrowserHistory; Get-NetworkArtifacts; Get-RecentActivity
        Get-SystemArtifacts; Get-EventLogAnalysis; Get-UserProfile
        $rpt = New-HTMLReport
        Write-Host ""; Write-Host "  ============================================" -ForegroundColor Cyan
        Write-Good "Done! Hits: $($script:Hits.Count)"; Write-Info "Report: $rpt"
        return
    }

    $done = $false
    while (-not $done) {
        Write-Host ""
        $choice = Show-Menu
        switch ($choice) {
            '1' { Get-SystemInfo }
            '2' { Invoke-KeywordSearch }
            '3' { Get-USBHistory }
            '4' { Get-RDPHistory }
            '5' { Get-BrowserHistory }
            '6' { Get-NetworkArtifacts }
            '7' { Get-RecentActivity }
            '8' { Get-SystemArtifacts }
            '9' { Get-EventLogAnalysis }
            'A' {
                Get-SystemInfo; Invoke-KeywordSearch; Get-USBHistory; Get-RDPHistory
                Get-BrowserHistory; Get-NetworkArtifacts; Get-RecentActivity
                Get-SystemArtifacts; Get-EventLogAnalysis; Get-UserProfile
                $done = $true
            }
            'R' { $done = $true }
            'Q' { Write-Host "  Exiting." -ForegroundColor DarkGray; return }
            default { Write-Warn "Invalid selection. Use 1-9, A, R, or Q." }
        }
    }

    $rpt = New-HTMLReport
    Write-Host ""
    Write-Host "  ============================================" -ForegroundColor Cyan
    Write-Good "Triage complete!"
    Write-Info "Report       : $rpt"
    Write-Info "Output Dir   : $($script:OutDir)"
    Write-Info "Keyword Hits : $($script:Hits.Count)"
    $totalDur = if ($script:RunStart) { [math]::Round(((Get-Date)-$script:RunStart).TotalMinutes,1) } else { '?' }
    Write-Info "Total time   : $totalDur minutes"
    Write-Info "Started      : $(if($script:RunStart){$script:RunStart.ToString('HH:mm:ss')}else{'?'})"
    Write-Info "Finished     : $((Get-Date).ToString('HH:mm:ss'))"
    if ($script:Report['UserProfile']) {
        Write-Info "User profile : $($script:Report['UserProfile'].PrimaryProfile)"
    }
    Write-Host "  ============================================" -ForegroundColor Cyan

    $open = Read-Host "`n  Open report in browser? [Y/N]"
    if ($open -eq 'Y') { Start-Process $rpt }
}

Invoke-TriageX
