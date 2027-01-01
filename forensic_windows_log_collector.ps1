#Requires -Version 5.1
<#
.SYNOPSIS
    Forensic Log Collection & Parsing Script - Windows
.DESCRIPTION
    Collects and parses ALL Windows logs from system installation date to present.
    Covers: System, Security, Application, PowerShell, RDP, Task Scheduler,
            Network, WMI, Defender, Firewall, USB, and more.
    Output: Structured CSV + HTML report + TXT summary for forensic analysis.
.AUTHOR
    Prem Basnet (Astra) | Vairav Technology Security Pvt. Ltd.
.VERSION
    3.0
#>

[CmdletBinding()]
param(
    [string]$OutputPath    = "$env:USERPROFILE\Desktop\ForensicLogs_$(hostname)_$(Get-Date -f 'yyyyMMdd_HHmmss')",
    [int]   $MaxEventsPerLog = 5000,   # 0 = every event
    [switch]$SkipLargeScans,
    [string]$MemoryDumpTool,      # optional path to WinPmem for a full RAM image
    [switch]$NoIcons,
    [switch]$BrowserArtifacts,    # opt-in: extensions, history, downloads, login metadata
    [string]$IocFile,             # optional domains / extension IDs, one per line
    [string]$UsersRoot = "$env:SystemDrive\Users"
)

if ($IocFile) {
    if (-not (Test-Path -LiteralPath $IocFile -PathType Leaf)) { Write-Error "Indicator file not found: $IocFile"; exit 2 }
    $BrowserArtifacts = $true
}

# StrictMode stays off: one missing property must not abort a whole section
Set-StrictMode -Off
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference    = "SilentlyContinue"

# --- SETUP ------------------------------------------------------------------
$Timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$HostName    = $env:COMPUTERNAME
$CsvDir      = Join-Path $OutputPath "CSV"
$RawDir      = Join-Path $OutputPath "RAW"
$ReportFile  = Join-Path $OutputPath "FORENSIC_REPORT_${HostName}_${Timestamp}.txt"
$HtmlReport  = Join-Path $OutputPath "FORENSIC_REPORT_${HostName}_${Timestamp}.html"
$SummaryFile = Join-Path $OutputPath "SUMMARY_${HostName}_${Timestamp}.txt"

foreach ($dir in @($OutputPath, $CsvDir, $RawDir)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

# --- HELPERS ----------------------------------------------------------------
# Emoji need Windows Terminal or PowerShell 7; the legacy console shows boxes
$UseIcons = (-not $NoIcons) -and ($env:WT_SESSION -or $PSVersionTable.PSVersion.Major -ge 7)
if ($UseIcons) { try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {} }

function Get-Icon {
    param([string]$Title)
    if (-not $UseIcons) { return "" }
    $code = switch -Regex ($Title) {
        "VOLATILE|MEMORY"     { 0x1F9E0; break }
        "INSTALL DATE|INSTALLATION" { 0x1F4C5; break }
        "PERSISTENCE"         { 0x1F6AA; break }
        "BROWSER"             { 0x1F9ED; break }
        "SECURITY|DEFENDER"   { 0x1F6E1; break }
        "NETWORK|RDP"         { 0x1F310; break }
        "USB"                 { 0x1F50C; break }
        "USER"                { 0x1F464; break }
        "PROCESS"             { 0x1F9E9; break }
        "SUMMARY"             { 0x1F4CA; break }
        "SOFTWARE|APPLICATION" { 0x1F4E6; break }
        default               { 0x1F4C1 }
    }
    return [char]::ConvertFromUtf32($code) + " "
}

# One line, safely truncated; works when the message is empty
function Get-Text {
    param($Value, [int]$Max = 300)
    $text = ([string]$Value) -replace "[`r`n`t]+", " "
    if ($text.Length -gt $Max) { $text.Substring(0, $Max) } else { $text }
}

function ConvertTo-UtcString {
    param($Date)
    if ($Date) { $Date.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss'Z'") } else { "" }
}

function Get-UtcNow { [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'") }

# Save one set of objects as CSV
function Save-Table {
    param($Data, [string]$FileName, [string]$Title)
    $rows = @($Data | Where-Object { $null -ne $_ })
    if ($rows.Count -gt 0) {
        $rows | Export-Csv (Join-Path $CsvDir $FileName) -NoTypeInformation -Encoding UTF8
    }
    Add-Content -Path $ReportFile -Value "`n[$Title] $($rows.Count) rows -> $FileName"
    Write-Log "  -> $($rows.Count) rows -> $FileName"
}

function Write-Banner {
    Write-Host ""
    Write-Host " +===========================================================+" -ForegroundColor Cyan
    Write-Host " |   FORENSIC WINDOWS LOG COLLECTOR v3.0                     |" -ForegroundColor Cyan
    Write-Host " |   Vairav Technology Security Pvt. Ltd.                    |" -ForegroundColor Cyan
    Write-Host " |   Full-spectrum log acquisition - install date to now     |" -ForegroundColor Cyan
    Write-Host " +===========================================================+" -ForegroundColor Cyan
    Write-Host ""
}

function Write-Section {
    param([string]$Title)
    Write-Host "`n======================================================" -ForegroundColor Cyan
    Write-Host "  $(Get-Icon $Title)$Title" -ForegroundColor Yellow
    Write-Host "======================================================" -ForegroundColor Cyan
    Add-Content -Path $ReportFile -Value "`n################################################################################"
    Add-Content -Path $ReportFile -Value "## $Title"
    Add-Content -Path $ReportFile -Value "## $(Get-UtcNow)"
    Add-Content -Path $ReportFile -Value "################################################################################"
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $colors = @{ "INFO" = "Green"; "WARN" = "Yellow"; "ERROR" = "Red"; "DEBUG" = "Gray" }
    $marks = @{ "INFO" = 0x2705; "WARN" = 0x26A0; "ERROR" = 0x274C; "DEBUG" = 0x1F41B }
    $mark = if ($UseIcons) { [char]::ConvertFromUtf32($marks[$Level]) + " " } else { "" }
    Write-Host "$mark[$Level] $Message" -ForegroundColor $colors[$Level]
}

function Export-Events {
    param(
        [string]$LogName,
        [int[]]$EventIds,
        [string]$CsvFileName,
        [string]$SectionTitle,
        [scriptblock]$ParseBlock,
        [string]$FilterXml = $null,
        [int[]]$Levels
    )
    Write-Log "Collecting: $SectionTitle"
    Add-Content -Path $ReportFile -Value "`n[$SectionTitle]"

    try {
        # Get-WinEvent has no -Id parameter: IDs and levels go in the filter
        $filter = @{ LogName = $LogName }
        if ($EventIds) { $filter['Id'] = $EventIds }
        if ($Levels)   { $filter['Level'] = $Levels }
        $query = @{ ErrorAction = "Stop" }
        if ($FilterXml) { $query['FilterXml'] = $FilterXml } else { $query['FilterHashtable'] = $filter }
        if ($MaxEventsPerLog -gt 0) { $query['MaxEvents'] = $MaxEventsPerLog }

        try {
            $events = @(Get-WinEvent @query)
        } catch {
            if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") { throw }
            $events = @()
        }
        if ($MaxEventsPerLog -gt 0 -and $events.Count -ge $MaxEventsPerLog) {
            $note = "TRUNCATED: only the newest $MaxEventsPerLog events (use -MaxEventsPerLog 0 for all)"
            Add-Content -Path $ReportFile -Value "  [$note]"
            Write-Log "  $SectionTitle $note" "WARN"
        }

        if (-not $events) {
            Add-Content -Path $ReportFile -Value "  [No events found or access denied]"
            return
        }

        $parsed = @($events | ForEach-Object { & $ParseBlock $_ } | Where-Object { $_ -ne $null })

        if ($parsed) {
            $parsed | Export-Csv -Path (Join-Path $CsvDir $CsvFileName) -NoTypeInformation -Encoding UTF8
            $parsed | ForEach-Object {
                $line = ($_.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join " | "
                Add-Content -Path $ReportFile -Value "  $line"
            }
            Write-Log "  -> $($parsed.Count) events parsed -> $CsvFileName"
        }
    }
    catch {
        Add-Content -Path $ReportFile -Value "  [Error: $($_.Exception.Message)]"
        Write-Log "  $SectionTitle not collected: $($_.Exception.Message)" "WARN"
    }
}

function Format-EventXml {
    param($Event)
    try { [xml]$Event.ToXml() } catch { $null }
}

# --- 0. VOLATILE (IN-MEMORY) DATA: collected first, lost at reboot ----------
function Get-MemoryImage {
    if (-not $MemoryDumpTool) { return }
    Write-Section "0a. FULL MEMORY IMAGE"
    $image = Join-Path $RawDir "memory.raw"
    if (Test-Path -LiteralPath $MemoryDumpTool -PathType Leaf) {
        & $MemoryDumpTool $image | Out-Host
    }
    # WinPmem exit codes differ between releases, so check the file itself
    if ((Test-Path -LiteralPath $image) -and (Get-Item -LiteralPath $image).Length -gt 0) {
        Add-Content -Path $ReportFile -Value "Full memory image: $image (tool: $MemoryDumpTool)"
        Write-Log "Memory image: $image"
    } else {
        Add-Content -Path $ReportFile -Value "Full memory image: FAILED (tool: $MemoryDumpTool)"
        Write-Log "Memory acquisition failed (needs Administrator)" "ERROR"
    }
}

function Get-VolatileData {
    Write-Section "0. VOLATILE (IN-MEMORY) DATA"

    $procs = @(Get-CimInstance Win32_Process)
    $hashCache = @{}
    $sigCache  = @{}
    $rows = foreach ($p in $procs) {
        $path = $p.ExecutablePath
        if ($path -and -not $hashCache.ContainsKey($path)) {
            $hashCache[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            $sigCache[$path]  = [string](Get-AuthenticodeSignature -LiteralPath $path).Status
        }
        [PSCustomObject]@{
            PID            = $p.ProcessId
            PPID           = $p.ParentProcessId
            Name           = $p.Name
            ExecutablePath = $path
            CommandLine    = $p.CommandLine
            StartedUtc     = ConvertTo-UtcString $p.CreationDate
            SHA256         = if ($path) { $hashCache[$path] } else { "" }
            Signature      = if ($path) { $sigCache[$path] } else { "" }
        }
    }
    Save-Table $rows "00a_volatile_processes.csv" "Processes in memory"

    $modules = foreach ($proc in Get-Process) {
        foreach ($m in $proc.Modules) {
            [PSCustomObject]@{ PID = $proc.Id; Process = $proc.ProcessName; Module = $m.ModuleName; Path = $m.FileName }
        }
    }
    Save-Table $modules "00b_volatile_loaded_modules.csv" "Loaded modules (DLLs)"

    $tcp = Get-NetTCPConnection | Select-Object @{N="Protocol";E={"TCP"}}, LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
    $udp = Get-NetUDPEndpoint   | Select-Object @{N="Protocol";E={"UDP"}}, LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
    Save-Table (@($tcp) + @($udp)) "00c_volatile_network_endpoints.csv" "Network endpoints"

    Save-Table (Get-DnsClientCache | Select-Object Entry, Type, Data, TimeToLive) "00d_volatile_dns_cache.csv" "DNS cache"
    Save-Table (Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State) "00e_volatile_arp.csv" "ARP cache"
    Save-Table (Get-SmbSession | Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsExists) "00f_volatile_smb_sessions.csv" "Inbound SMB sessions"
    Save-Table (Get-CimInstance Win32_LoggedOnUser | ForEach-Object {
        [PSCustomObject]@{ User = "$($_.Antecedent.Domain)\$($_.Antecedent.Name)"; LogonId = $_.Dependent.LogonId }
    }) "00g_volatile_logon_sessions.csv" "Logon sessions"
    Save-Table (Get-CimInstance Win32_SystemDriver -Filter "State='Running'" | Select-Object Name, DisplayName, PathName) "00h_volatile_drivers.csv" "Running drivers"
    Save-Table ([IO.Directory]::GetFiles("\\.\pipe\") | ForEach-Object { [PSCustomObject]@{ Pipe = $_ } }) "00i_volatile_named_pipes.csv" "Named pipes"

    # Text output from built-in tools, including live event trace sessions
    $volatileDir = Join-Path $RawDir "volatile"
    New-Item -ItemType Directory -Force -Path $volatileDir | Out-Null
    logman query -ets          | Out-File (Join-Path $volatileDir "etw_sessions.txt") -Encoding UTF8
    klist sessions             | Out-File (Join-Path $volatileDir "kerberos_sessions.txt") -Encoding UTF8
    quser 2>&1                 | Out-File (Join-Path $volatileDir "interactive_users.txt") -Encoding UTF8
    ipconfig /displaydns       | Out-File (Join-Path $volatileDir "ipconfig_displaydns.txt") -Encoding UTF8
    netstat -ano               | Out-File (Join-Path $volatileDir "netstat.txt") -Encoding UTF8
    route print                | Out-File (Join-Path $volatileDir "routes.txt") -Encoding UTF8
}

# --- 1. SYSTEM INSTALLATION DATE --------------------------------------------
function Get-InstallDate {
    Write-Section "1. SYSTEM INSTALLATION DATE"
    Write-Log "Detecting install date"

    $installDate = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").InstallDate
    if ($installDate) {
        $installDateTime = [System.DateTimeOffset]::FromUnixTimeSeconds($installDate).DateTime
    } else {
        $installDateTime = (Get-CimInstance Win32_OperatingSystem).InstallDate
    }

    $osInfo = Get-CimInstance Win32_OperatingSystem
    $csInfo = Get-CimInstance Win32_ComputerSystem
    $biosInfo = Get-CimInstance Win32_BIOS

    $data = [ordered]@{
        Hostname          = $HostName
        "Install Date"    = $installDateTime
        "Collection Date" = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        "OS Name"         = $osInfo.Caption
        "OS Version"      = $osInfo.Version
        "OS Build"        = $osInfo.BuildNumber
        "OS Architecture" = $osInfo.OSArchitecture
        "Last Boot"       = $osInfo.LastBootUpTime
        "Uptime"          = (New-TimeSpan -Start $osInfo.LastBootUpTime -End (Get-Date)).ToString()
        "Domain"          = $csInfo.Domain
        "Total RAM"       = "$([math]::Round($csInfo.TotalPhysicalMemory/1GB, 2)) GB"
        "BIOS Version"    = $biosInfo.SMBIOSBIOSVersion
        "Serial Number"   = $biosInfo.SerialNumber
    }

    $script:InstallDate = $installDateTime
    $data.GetEnumerator() | ForEach-Object {
        Add-Content -Path $ReportFile -Value ("  {0,-25}: {1}" -f $_.Key, $_.Value)
    }
    $data | ForEach-Object { [PSCustomObject]$_ } | Export-Csv (Join-Path $CsvDir "00_system_info.csv") -NoTypeInformation -Encoding UTF8

    Write-Log "Install date detected: $installDateTime"
}

# --- 2. SECURITY LOGS -------------------------------------------------------
function Get-SecurityLogs {
    Write-Section "2. SECURITY EVENT LOGS"

    # Successful Logons (4624)
    Export-Events -LogName "Security" -EventIds @(4624) -CsvFileName "02a_logon_success.csv" `
        -SectionTitle "Successful Logon Events (4624)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated    = (ConvertTo-UtcString $e.TimeCreated)
            EventId        = $e.Id
            SubjectUser    = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            TargetUser     = ($d | Where-Object Name -eq "TargetUserName").'#text'
            LogonType      = ($d | Where-Object Name -eq "LogonType").'#text'
            LogonTypeName  = switch(($d | Where-Object Name -eq "LogonType").'#text'){
                               "2" {"Interactive"} "3" {"Network"} "4" {"Batch"} "5" {"Service"}
                               "7" {"Unlock"}      "8" {"NetworkCleartext"} "10" {"RemoteInteractive"}
                               "11" {"CachedInteractive"} default {"Unknown"} }
            WorkstationName= ($d | Where-Object Name -eq "WorkstationName").'#text'
            IPAddress      = ($d | Where-Object Name -eq "IpAddress").'#text'
            IPPort         = ($d | Where-Object Name -eq "IpPort").'#text'
            ProcessName    = ($d | Where-Object Name -eq "ProcessName").'#text'
            AuthPackage    = ($d | Where-Object Name -eq "AuthenticationPackageName").'#text'
            LogonGuid      = ($d | Where-Object Name -eq "LogonGuid").'#text'
        }
    }

    # Failed Logons (4625)
    Export-Events -LogName "Security" -EventIds @(4625) -CsvFileName "02b_logon_failed.csv" `
        -SectionTitle "Failed Logon Events (4625)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated    = (ConvertTo-UtcString $e.TimeCreated)
            EventId        = $e.Id
            TargetUser     = ($d | Where-Object Name -eq "TargetUserName").'#text'
            TargetDomain   = ($d | Where-Object Name -eq "TargetDomainName").'#text'
            LogonType      = ($d | Where-Object Name -eq "LogonType").'#text'
            FailureReason  = ($d | Where-Object Name -eq "FailureReason").'#text'
            Status         = ($d | Where-Object Name -eq "Status").'#text'
            SubStatus      = ($d | Where-Object Name -eq "SubStatus").'#text'
            WorkstationName= ($d | Where-Object Name -eq "WorkstationName").'#text'
            IPAddress      = ($d | Where-Object Name -eq "IpAddress").'#text'
            IPPort         = ($d | Where-Object Name -eq "IpPort").'#text'
        }
    }

    # Logoffs (4634, 4647)
    Export-Events -LogName "Security" -EventIds @(4634, 4647) -CsvFileName "02c_logoff.csv" `
        -SectionTitle "Logoff Events (4634, 4647)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            User        = ($d | Where-Object Name -eq "TargetUserName").'#text'
            Domain      = ($d | Where-Object Name -eq "TargetDomainName").'#text'
            LogonType   = ($d | Where-Object Name -eq "LogonType").'#text'
            LogonId     = ($d | Where-Object Name -eq "TargetLogonId").'#text'
        }
    }

    # Account Management (4720, 4722, 4725, 4726, 4738, 4740, 4756)
    Export-Events -LogName "Security" -EventIds @(4720,4722,4725,4726,4738,4740,4756,4757,4767) `
        -CsvFileName "02d_account_management.csv" -SectionTitle "Account Management Events" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        $eventDesc = switch($e.Id){
            4720 {"Account Created"}   4722 {"Account Enabled"}   4725 {"Account Disabled"}
            4726 {"Account Deleted"}   4738 {"Account Changed"}   4740 {"Account Locked Out"}
            4756 {"Member Added to Group"} 4757 {"Member Removed from Group"} 4767 {"Account Unlocked"}
            default {"Account Event"} }
        [PSCustomObject]@{
            TimeCreated   = (ConvertTo-UtcString $e.TimeCreated)
            EventId       = $e.Id
            EventDesc     = $eventDesc
            TargetUser    = ($d | Where-Object Name -eq "TargetUserName").'#text'
            TargetDomain  = ($d | Where-Object Name -eq "TargetDomainName").'#text'
            SubjectUser   = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            SubjectDomain = ($d | Where-Object Name -eq "SubjectDomainName").'#text'
        }
    }

    # Privilege Use (4672, 4673, 4674)
    Export-Events -LogName "Security" -EventIds @(4672,4673,4674) -CsvFileName "02e_privilege_use.csv" `
        -SectionTitle "Privilege Use Events (4672,4673,4674)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            SubjectUser  = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            SubjectDomain= ($d | Where-Object Name -eq "SubjectDomainName").'#text'
            PrivilegeList= ($d | Where-Object Name -eq "PrivilegeList").'#text'
            ProcessName  = ($d | Where-Object Name -eq "ProcessName").'#text'
        }
    }

    # Object Access (4663 - file, reg access)
    Export-Events -LogName "Security" -EventIds @(4663) -CsvFileName "02f_object_access.csv" `
        -SectionTitle "Object Access Events (4663)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated   = (ConvertTo-UtcString $e.TimeCreated)
            SubjectUser   = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            ObjectType    = ($d | Where-Object Name -eq "ObjectType").'#text'
            ObjectName    = ($d | Where-Object Name -eq "ObjectName").'#text'
            AccessMask    = ($d | Where-Object Name -eq "AccessMask").'#text'
            ProcessName   = ($d | Where-Object Name -eq "ProcessName").'#text'
        }
    }

    # Process Creation (4688)
    Export-Events -LogName "Security" -EventIds @(4688) -CsvFileName "02g_process_creation.csv" `
        -SectionTitle "Process Creation Events (4688)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        $cmdLine = ($d | Where-Object Name -eq "CommandLine").'#text'
        $suspicious = ""
        if ($cmdLine -match "powershell.*-enc|-nop|-w hidden|bypass|downloadstring|iex|invoke-expression|mimikatz|whoami|net user|reg add|schtasks|mshta|wscript|cscript|regsvr32") {
            $suspicious = "!SUSPICIOUS!"
        }
        [PSCustomObject]@{
            TimeCreated   = (ConvertTo-UtcString $e.TimeCreated)
            SubjectUser   = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            NewProcess    = ($d | Where-Object Name -eq "NewProcessName").'#text'
            ParentProcess = ($d | Where-Object Name -eq "ParentProcessName").'#text'
            CommandLine   = $cmdLine
            TokenType     = ($d | Where-Object Name -eq "TokenElevationType").'#text'
            Suspicious    = $suspicious
        }
    }

    # Audit Policy Changes (4719)
    Export-Events -LogName "Security" -EventIds @(4719) -CsvFileName "02h_audit_policy_change.csv" `
        -SectionTitle "Audit Policy Change (4719)" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        [PSCustomObject]@{
            TimeCreated    = (ConvertTo-UtcString $e.TimeCreated)
            SubjectUser    = ($d | Where-Object Name -eq "SubjectUserName").'#text'
            Category       = ($d | Where-Object Name -eq "CategoryId").'#text'
            SubCategory    = ($d | Where-Object Name -eq "SubcategoryId").'#text'
            AuditPolicyChange= ($d | Where-Object Name -eq "AuditPolicyChanges").'#text'
        }
    }
}

# --- 3. SYSTEM LOGS ---------------------------------------------------------
function Get-SystemLogs {
    Write-Section "3. SYSTEM EVENT LOGS"

    # System errors and warnings
    Export-Events -LogName "System" -EventIds $null -CsvFileName "03a_system_errors.csv" -Levels @(1,2,3) `
        -SectionTitle "System Errors and Warnings" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            Level        = switch($e.Level){ 1{"Critical"} 2{"Error"} 3{"Warning"} default{"Info"} }
            Source       = $e.ProviderName
            Message      = (Get-Text $e.Message 300)
            Computer     = $e.MachineName
        }
    }

    # Service control events
    Export-Events -LogName "System" -EventIds @(7034,7035,7036,7040,7045) `
        -CsvFileName "03b_service_events.csv" -SectionTitle "Service Control Events (7034-7045)" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            7034 {"Service Crashed"}      7035 {"Service Control Sent"}
            7036 {"Service State Changed"} 7040 {"Service Start Type Changed"}
            7045 {"New Service Installed"} default {"Service Event"} }
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = $desc
            ServiceName = if($e.Message -match "service name is ([^.`n]+)") { $Matches[1] } else { $e.Properties[0].Value }
            Message     = (Get-Text $e.Message 200)
        }
    }

    # System startup/shutdown
    Export-Events -LogName "System" -EventIds @(1074,1076,6005,6006,6008,6009) `
        -CsvFileName "03c_startupshutdown.csv" -SectionTitle "Startup/Shutdown Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            1074 {"System Shutdown Initiated"} 1076 {"Shutdown Reason"}
            6005 {"Event Log Started"}         6006 {"Event Log Stopped"}
            6008 {"Unexpected Shutdown"}       6009 {"System Version Info"}
            default {"Startup/Shutdown"} }
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = $desc
            User        = if($e.UserId) { $e.UserId.Value } else { "SYSTEM" }
            Message     = (Get-Text $e.Message 250)
        }
    }

    # Driver/Hardware errors. Kernel-General and Kernel-Processor-Power reuse
    # these IDs, so the query must name the storage providers
    $storage = "disk","Ntfs","Microsoft-Windows-Ntfs","volmgr","volsnap","stornvme","storahci"
    $byName  = ($storage | ForEach-Object { "@Name='$_'" }) -join " or "
    $diskXml = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[Provider[$byName] and (EventID=7 or EventID=11 or EventID=15 or EventID=51 or EventID=52 or EventID=55)]]</Select></Query></QueryList>"
    Export-Events -LogName "System" -FilterXml $diskXml `
        -CsvFileName "03d_disk_driver_errors.csv" -SectionTitle "Disk/Driver Errors" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            Source      = $e.ProviderName
            Message     = (Get-Text $e.Message 300)
        }
    }
}

# --- 4. APPLICATION LOGS ----------------------------------------------------
function Get-ApplicationLogs {
    Write-Section "4. APPLICATION EVENT LOGS"

    Export-Events -LogName "Application" -EventIds $null -CsvFileName "04a_application_errors.csv" -Levels @(1,2,3) `
        -SectionTitle "Application Errors and Warnings" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            Level        = switch($e.Level){ 1{"Critical"} 2{"Error"} 3{"Warning"} default{"Info"} }
            Source       = $e.ProviderName
            Message      = (Get-Text $e.Message 400)
        }
    }

    # Application crashes (WER - 1000, 1001)
    Export-Events -LogName "Application" -EventIds @(1000, 1001, 1002) `
        -CsvFileName "04b_app_crashes.csv" -SectionTitle "Application Crashes (WER)" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated   = (ConvertTo-UtcString $e.TimeCreated)
            EventId       = $e.Id
            EventDesc     = if($e.Id -eq 1000){"App Crash"}elseif($e.Id -eq 1001){"Crash Report Queued"}else{"Hang"}
            Application   = $e.Properties[$(if($e.Id -eq 1001){5}else{0})].Value
            Version       = $e.Properties[$(if($e.Id -eq 1001){6}else{1})].Value
            FaultModule   = $e.Properties[3].Value
            ReportType    = if($e.Id -eq 1001) { $e.Properties[2].Value } else { "" }
        }
    }
}

# --- 5. POWERSHELL & SCRIPT LOGS --------------------------------------------
function Get-PowerShellLogs {
    Write-Section "5. POWERSHELL EXECUTION LOGS"

    # PS Script Block Logging (4104)
    Export-Events -LogName "Microsoft-Windows-PowerShell/Operational" -EventIds @(4104) `
        -CsvFileName "05a_ps_scriptblock.csv" -SectionTitle "PowerShell Script Block (4104)" -ParseBlock {
        param($e)
        $msg = $e.Message
        $suspicious = ""
        if ($msg -match "-enc|downloadstring|iex|invoke-expression|bypass|hidden|mimikatz|amsi|base64|frombase64|shellcode|invoke-web") {
            $suspicious = "!SUSPICIOUS!"
        }
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            ScriptBlock  = Get-Text $msg 4000
            Suspicious   = $suspicious
        }
    }

    # PS Engine start/stop (400, 403)
    Export-Events -LogName "Windows PowerShell" -EventIds @(400, 403, 600) `
        -CsvFileName "05b_ps_engine.csv" -SectionTitle "PowerShell Engine Events" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = if($e.Id -eq 400){"PS Engine Started"}elseif($e.Id -eq 403){"PS Engine Stopped"}else{"Provider Loaded"}
            Message     = (Get-Text $e.Message 300)
        }
    }
}

# --- 6. TASK SCHEDULER LOGS -------------------------------------------------
function Get-TaskSchedulerLogs {
    Write-Section "6. TASK SCHEDULER LOGS"

    Export-Events -LogName "Microsoft-Windows-TaskScheduler/Operational" `
        -EventIds @(106, 107, 140, 141, 200, 201, 202, 325, 326, 327) `
        -CsvFileName "06a_scheduled_tasks.csv" -SectionTitle "Task Scheduler Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            106 {"Task Registered"}   107 {"Task Triggered"}    140 {"Task Updated"}
            141 {"Task Deleted"}      200 {"Task Action Started"} 201 {"Task Action Completed"}
            202 {"Task Action Failed"} 325 {"Task Engine Started"} 326 {"Task Engine Stopped"}
            327 {"Task Engine Idle"}  default {"Task Event"} }
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = $desc
            TaskName    = if($e.Properties.Count -gt 0) { $e.Properties[0].Value } else { "Unknown" }
            User        = if($e.Properties.Count -gt 1) { $e.Properties[1].Value } else { "System" }
            Message     = (Get-Text $e.Message 250)
        }
    }

    # Enumerate all scheduled tasks (current state)
    Write-Section "6b. REGISTERED SCHEDULED TASKS (CURRENT)"
    Write-Log "Enumerating all scheduled tasks"
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object TaskName, TaskPath, State,
        @{N="Author";E={$_.Principal.UserId}},
        @{N="Actions";E={($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "}},
        @{N="Triggers";E={($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join "; "}}
    if ($tasks) {
        $tasks | Export-Csv (Join-Path $CsvDir "06b_scheduled_tasks_current.csv") -NoTypeInformation -Encoding UTF8
        $tasks | ForEach-Object {
            $taskLine = "  [$($_.State)] $($_.TaskPath)$($_.TaskName) -- $($_.Actions)"
            Add-Content -Path $ReportFile -Value $taskLine
        }
    }
}

# --- 7. NETWORK LOGS --------------------------------------------------------
function Get-NetworkLogs {
    Write-Section "7. NETWORK LOGS"

    # Current connections
    Write-Log "Collecting network connections"
    $connections = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
        $proc = try { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } catch { "Unknown" }
        $stateDesc = switch($_.State){ "Established"{"ESTABLISHED"} "Listen"{"LISTEN"} "TimeWait"{"TIME_WAIT"} "CloseWait"{"CLOSE_WAIT"} default{"$_"} }
        [PSCustomObject]@{
            LocalAddress   = $_.LocalAddress
            LocalPort      = $_.LocalPort
            RemoteAddress  = $_.RemoteAddress
            RemotePort     = $_.RemotePort
            State          = $stateDesc
            OwningProcess  = $_.OwningProcess
            ProcessName    = $proc
            CreationTime   = $_.CreationTime
        }
    }
    if ($connections) {
        $connections | Export-Csv (Join-Path $CsvDir "07a_network_connections.csv") -NoTypeInformation -Encoding UTF8
        $connections | ForEach-Object {
            Add-Content -Path $ReportFile -Value ("  [$($_.State)] {0}:{1} -> {2}:{3} PID={4} [{5}]" -f $_.LocalAddress,$_.LocalPort,$_.RemoteAddress,$_.RemotePort,$_.OwningProcess,$_.ProcessName)
        }
    }

    # DNS cache
    Write-Log "Collecting DNS cache"
    $dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Name, Type, Status, TimeToLive, DataLength, Data
    if ($dnsCache) {
        $dnsCache | Export-Csv (Join-Path $CsvDir "07b_dns_cache.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[DNS Cache]"
        $dnsCache | ForEach-Object { Add-Content -Path $ReportFile -Value ("  {0,-50} TTL={1,-8} Type={2,-8} Data={3}" -f $_.Entry, $_.TimeToLive, $_.Type, $_.Data) }
    }

    # Network adapters
    $adapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status, LinkSpeed, MediaType
    $adapters | Export-Csv (Join-Path $CsvDir "07c_network_adapters.csv") -NoTypeInformation -Encoding UTF8
    Add-Content -Path $ReportFile -Value "`n[Network Adapters]"
    $adapters | ForEach-Object {
        $adapterLine = "  [$($_.Status)] $($_.Name) -- MAC=$($_.MacAddress) -- $($_.InterfaceDescription)"
        Add-Content -Path $ReportFile -Value $adapterLine
    }

    # IP config
    $ipconfig = Get-NetIPAddress | Where-Object { $_.AddressFamily -in @("IPv4","IPv6") } | `
        Select-Object InterfaceAlias, AddressFamily, IPAddress, PrefixLength, AddressState
    $ipconfig | Export-Csv (Join-Path $CsvDir "07d_ip_config.csv") -NoTypeInformation -Encoding UTF8

    # ARP
    $arp = Get-NetNeighbor | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State
    $arp | Export-Csv (Join-Path $CsvDir "07e_arp_cache.csv") -NoTypeInformation -Encoding UTF8

    # Firewall log events
    Export-Events -LogName "Security" -EventIds @(5156, 5157, 5158, 5159) `
        -CsvFileName "07f_firewall_events.csv" -SectionTitle "Windows Firewall Connection Events" -ParseBlock {
        param($e)
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $d = $xml.Event.EventData.Data
        $desc = switch($e.Id){ 5156{"Permitted"} 5157{"Blocked"} 5158{"Bind Permitted"} 5159{"Bind Blocked"} default{"?"} }
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            Action       = $desc
            ProcessName  = ($d | Where-Object Name -eq "Application").'#text'
            Protocol     = ($d | Where-Object Name -eq "Protocol").'#text'
            SourceIP     = ($d | Where-Object Name -eq "SourceAddress").'#text'
            SourcePort   = ($d | Where-Object Name -eq "SourcePort").'#text'
            DestIP       = ($d | Where-Object Name -eq "DestAddress").'#text'
            DestPort     = ($d | Where-Object Name -eq "DestPort").'#text'
            Direction    = ($d | Where-Object Name -eq "Direction").'#text'
        }
    }
}

# --- 8. RDP / REMOTE ACCESS LOGS --------------------------------------------
function Get-RDPLogs {
    Write-Section "8. RDP & REMOTE ACCESS LOGS"

    Export-Events -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" `
        -EventIds @(21, 22, 23, 24, 25, 39, 40) -CsvFileName "08a_rdp_sessions.csv" `
        -SectionTitle "RDP Session Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            21 {"Session Logon"}    22 {"Shell Start"}      23 {"Session Logoff"}
            24 {"Session Disconnect"} 25 {"Session Reconnect"} 39 {"Session Disconnect (different session)"}
            40 {"Session Requested Disconnect"} default {"RDP Event"} }
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            EventDesc    = $desc
            User         = if($e.Properties.Count -gt 0) { $e.Properties[0].Value } else { "Unknown" }
            SessionId    = if($e.Properties.Count -gt 1) { $e.Properties[1].Value } else { "Unknown" }
            SourceIP     = if($e.Properties.Count -gt 2) { $e.Properties[2].Value } else { "Unknown" }
        }
    }

    # RDP Authentication
    Export-Events -LogName "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational" `
        -EventIds @(131, 98) -CsvFileName "08b_rdp_auth.csv" `
        -SectionTitle "RDP Core Auth Events (131, 98)" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = if($e.Id -eq 131){"RDP Connection Request"}else{"Connection Closed"}
            ClientIP    = if($e.Properties.Count -gt 0) { $e.Properties[0].Value } else { "Unknown" }
            Message     = (Get-Text $e.Message 200)
        }
    }
}

# --- 9. WINDOWS DEFENDER / AV LOGS ------------------------------------------
function Get-DefenderLogs {
    Write-Section "9. WINDOWS DEFENDER / ANTIMALWARE LOGS"

    Export-Events -LogName "Microsoft-Windows-Windows Defender/Operational" `
        -EventIds @(1006, 1007, 1008, 1009, 1010, 1011, 1012, 1116, 1117, 1118, 1119) `
        -CsvFileName "09a_defender_events.csv" -SectionTitle "Windows Defender Threat Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            1006 {"Malware Detected"}   1007 {"Malware Action Taken"} 1008 {"Malware Action Failed"}
            1009 {"Quarantine Restored"} 1010 {"Quarantine Restore Failed"} 1011 {"History Delete"}
            1012 {"History Delete Failed"} 1116 {"Malware Detected"} 1117 {"Protective Action Taken"}
            1118 {"Protective Action Failed"} 1119 {"Protective Action Critically Failed"} default {"Defender Event"} }
        $xml = Format-EventXml $e
        if (-not $xml) { return }
        $data = @{}
        foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = $d.'#text' } }
        [PSCustomObject]@{
            TimeCreated  = (ConvertTo-UtcString $e.TimeCreated)
            EventId      = $e.Id
            EventDesc    = $desc
            ThreatName   = $data["Threat Name"]
            SeverityName = $data["Severity Name"]
            ActionName   = $data["Action Name"]
            Path         = $data["Path"]
            Process      = $data["Process Name"]
            User         = $data["Detection User"]
        }
    }
}

# --- 10. WMI & AppLocker/SRP ------------------------------------------------
function Get-WMIAndAppLockerLogs {
    Write-Section "10. WMI ACTIVITY & APPLOCKER LOGS"

    Export-Events -LogName "Microsoft-Windows-WMI-Activity/Operational" `
        -EventIds @(5857, 5858, 5859, 5860, 5861) -CsvFileName "10a_wmi_events.csv" `
        -SectionTitle "WMI Activity Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){
            5857 {"Provider Host Started"} 5858 {"Provider Query Error"}
            5859 {"Event Subscription Created"} 5860 {"Event Consumer Created"} 5861 {"Filter-Consumer Binding"}
            default {"WMI Event"} }
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = $desc
            Message     = (Get-Text $e.Message 400)
        }
    }

    Export-Events -LogName "Microsoft-Windows-AppLocker/EXE and DLL" `
        -EventIds @(8003, 8004, 8006, 8007) -CsvFileName "10b_applocker_events.csv" `
        -SectionTitle "AppLocker Execution Events" -ParseBlock {
        param($e)
        $desc = switch($e.Id){ 8003{"Allowed(Audit)"}  8004{"Blocked(Audit)"} 8006{"Script Allowed"} 8007{"Script Blocked"} default{"AppLocker"} }
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = $desc
            User        = if($e.UserId) { $e.UserId.Value } else { "Unknown" }
            FilePath    = if($e.Properties.Count -gt 1) { $e.Properties[1].Value } else { "Unknown" }
            Publisher   = if($e.Properties.Count -gt 3) { $e.Properties[3].Value } else { "Unknown" }
        }
    }
}

# --- 11. USB & DEVICE LOGS --------------------------------------------------
function Get-USBLogs {
    Write-Section "11. USB & REMOVABLE DEVICE LOGS"

    Export-Events -LogName "Microsoft-Windows-DriverFrameworks-UserMode/Operational" `
        -EventIds @(2003, 2004, 2100, 2101) -CsvFileName "11a_usb_events.csv" `
        -SectionTitle "USB Connection Events" -ParseBlock {
        param($e)
        [PSCustomObject]@{
            TimeCreated = (ConvertTo-UtcString $e.TimeCreated)
            EventId     = $e.Id
            EventDesc   = if($e.Id -in @(2003,2004)){"Device Connected"}else{"Device Disconnected"}
            DeviceId    = if($e.Properties.Count -gt 0) { $e.Properties[0].Value } else { "Unknown" }
        }
    }

    # USB from registry (historical device list)
    Write-Log "Reading USB device history from registry"
    Add-Content -Path $ReportFile -Value "`n[Historical USB Devices - Registry]"
    try {
        $usbKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
        if (Test-Path $usbKey) {
            $usbDevices = Get-ChildItem $usbKey -ErrorAction SilentlyContinue | Get-ChildItem -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                [PSCustomObject]@{
                    DeviceKey    = $_.Name
                    FriendlyName = $props.FriendlyName
                    Mfg          = $props.Mfg
                    Class        = $props.Class
                }
            }
            $usbDevices | Export-Csv (Join-Path $CsvDir "11b_usb_registry.csv") -NoTypeInformation -Encoding UTF8
            $usbDevices | ForEach-Object {
                $usbLine = "  [$($_.Class)] $($_.FriendlyName) -- $($_.DeviceKey)"
                Add-Content -Path $ReportFile -Value $usbLine
            }
        }
    } catch {
        Add-Content -Path $ReportFile -Value "  [Access denied or key not found]"
    }
}

# --- 12. USER & LOCAL ACCOUNTS ----------------------------------------------
function Get-UserAccountInfo {
    Write-Section "12. LOCAL USERS, GROUPS & ACCOUNT POLICY"

    Write-Log "Collecting local user accounts"
    $users = Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, FullName, Description,
        PasswordRequired, PasswordLastSet, PasswordNeverExpires, LastLogon, AccountExpires,
        @{N="SID";E={$_.SID.Value}}
    if ($users) {
        $users | Export-Csv (Join-Path $CsvDir "12a_local_users.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Local User Accounts]"
        $users | ForEach-Object {
            Add-Content -Path $ReportFile -Value ("  [{0}] {1,-20} Enabled={2,-5} LastLogon={3,-25} PwdLastSet={4}" -f
                $_.SID, $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordLastSet)
        }
    }

    Write-Log "Collecting local groups"
    $groups = Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object {
        $groupName = $_.Name
        $members = try {
            (Get-LocalGroupMember -Group $groupName -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join "; "
        } catch { "" }
        [PSCustomObject]@{
            GroupName   = $groupName
            Description = $_.Description
            Members     = $members
        }
    }
    if ($groups) {
        $groups | Export-Csv (Join-Path $CsvDir "12b_local_groups.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Local Groups]"
        $groups | ForEach-Object { Add-Content -Path $ReportFile -Value "  [$($_.GroupName)] Members: $($_.Members)" }
    }

    # Autorun entries
    Write-Log "Collecting autorun / startup entries"
    $autoruns = @()
    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    )
    foreach ($path in $regPaths) {
        if (Test-Path $path) {
            $props = Get-ItemProperty $path -ErrorAction SilentlyContinue
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                $autoruns += [PSCustomObject]@{ RegistryPath = $path; Name = $_.Name; Value = $_.Value }
            }
        }
    }
    if ($autoruns) {
        $autoruns | Export-Csv (Join-Path $CsvDir "12c_autoruns.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Autorun Entries]"
        $autoruns | ForEach-Object { Add-Content -Path $ReportFile -Value "  [$($_.Name)] $($_.Value)  [Registry: $($_.RegistryPath)]" }
    }
}

# --- 13. PROCESS & SERVICE SNAPSHOT -----------------------------------------
function Get-ProcessServiceSnapshot {
    Write-Section "13. RUNNING PROCESSES & SERVICES"

    $processes = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
        $owner = try { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue).User } catch { "Unknown" }
        [PSCustomObject]@{
            PID           = $_.ProcessId
            PPID          = $_.ParentProcessId
            Name          = $_.Name
            ExecutablePath= $_.ExecutablePath
            CommandLine   = $_.CommandLine
            Owner         = $owner
            CreationDate  = $_.CreationDate
            WorkingSetMB  = [math]::Round($_.WorkingSetSize/1MB, 2)
        }
    }
    if ($processes) {
        $processes | Export-Csv (Join-Path $CsvDir "13a_processes.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Running Processes]"
        $processes | Sort-Object PID | ForEach-Object {
            Add-Content -Path $ReportFile -Value ("  PID={0,-7} PPID={1,-7} {2,-30} User={3,-20} CMD={4}" -f $_.PID,$_.PPID,$_.Name,$_.Owner,(Get-Text $_.CommandLine 200))
        }
    }

    $services = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, DisplayName,
        State, StartMode, PathName, StartName, Description
    if ($services) {
        $services | Export-Csv (Join-Path $CsvDir "13b_services.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Windows Services]"
        $services | Where-Object { $_.State -eq "Running" } | ForEach-Object {
            Add-Content -Path $ReportFile -Value ("  [RUNNING] {0,-40} Mode={1,-10} User={2,-20} Path={3}" -f $_.DisplayName, $_.StartMode, $_.StartName, $_.PathName)
        }
    }
}

# --- 14. INSTALLED SOFTWARE -------------------------------------------------
function Get-InstalledSoftware {
    Write-Section "14. INSTALLED SOFTWARE"

    $software = @()
    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($path in $regPaths) {
        $software += Get-ItemProperty $path -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName } |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation,
                @{N="RegistryPath";E={$path}}
    }
    if ($software) {
        $software | Sort-Object DisplayName | Export-Csv (Join-Path $CsvDir "14_installed_software.csv") -NoTypeInformation -Encoding UTF8
        Add-Content -Path $ReportFile -Value "`n[Installed Software]"
        $software | Sort-Object InstallDate -Descending | ForEach-Object {
            Add-Content -Path $ReportFile -Value ("  [{0,-12}] {1,-50} v{2,-15} Publisher={3}" -f $_.InstallDate, $_.DisplayName, $_.DisplayVersion, $_.Publisher)
        }
    }
}

# --- 15. BROWSER ARTIFACTS (opt-in: -BrowserArtifacts) -----------------------
# Extensions, history, downloads and saved-login METADATA. Passwords are never
# read or decrypted. Nothing is looked up online.
$SqliteSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class ForensicSqlite {
    const string Lib = "winsqlite3";   // ships with Windows 10 / Server 2016+
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr st, IntPtr tail);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_step(IntPtr st);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_column_count(IntPtr st);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern IntPtr sqlite3_column_text(IntPtr st, int i);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_column_bytes(IntPtr st, int i);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_finalize(IntPtr st);
    [DllImport(Lib, CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_close(IntPtr db);
    static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
    public static List<string[]> Query(string file, string sql) {
        IntPtr db, st = IntPtr.Zero;
        var rows = new List<string[]>();
        int rc = sqlite3_open_v2(Z(file), out db, 2, IntPtr.Zero);
        try {
            if (rc != 0) throw new Exception("sqlite open error " + rc);
            rc = sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero);
            if (rc != 0) throw new Exception("sqlite prepare error " + rc);
            while ((rc = sqlite3_step(st)) == 100) {
                var row = new string[sqlite3_column_count(st)];
                for (int i = 0; i < row.Length; i++) {
                    IntPtr p = sqlite3_column_text(st, i);
                    var b = new byte[p == IntPtr.Zero ? 0 : sqlite3_column_bytes(st, i)];
                    if (b.Length > 0) Marshal.Copy(p, b, 0, b.Length);
                    row[i] = Encoding.UTF8.GetString(b);
                }
                rows.Add(row);
            }
            if (rc != 101) throw new Exception("sqlite read error " + rc);
        } finally {
            if (st != IntPtr.Zero) sqlite3_finalize(st);
            sqlite3_close(db);
        }
        return rows;
    }
}
'@

# Copy a file the browser may still hold open
function Copy-Shared {
    param([string]$Source, [string]$Destination)
    $in = [IO.File]::Open($Source, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $out = [IO.File]::Create($Destination)
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    } finally { $in.Dispose() }
}

# Run SQL on a private temporary copy; the browser's own file is never opened
function Read-BrowserDb {
    param([string]$Path, [string]$Sql, [string]$KeepAs)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        foreach ($suffix in "", "-wal", "-journal") {
            if (Test-Path -LiteralPath "$Path$suffix") {
                Copy-Shared "$Path$suffix" (Join-Path $tmp "db$suffix")
                if ($KeepAs) {
                    $keep = Join-Path $RawDir "browser"
                    New-Item -ItemType Directory -Force -Path $keep | Out-Null
                    Copy-Item -LiteralPath (Join-Path $tmp "db$suffix") -Destination (Join-Path $keep "$KeepAs$suffix")
                }
            }
        }
        foreach ($row in [ForensicSqlite]::Query((Join-Path $tmp "db"), $Sql)) { , $row }
    } catch {
        Add-Content -Path $ReportFile -Value "  [!] could not read ${Path}: $($_.Exception.Message)"
        Write-Log "Could not read $Path" "WARN"
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

function Read-Json {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
            # PS 5.1 rejects empty property names, which browser files can contain
            $text -replace '([{,])\s*""\s*:', '$1"_empty":' | ConvertFrom-Json
        } catch {
            Add-Content -Path $ReportFile -Value "  [!] could not parse ${Path}: $($_.Exception.Message)"
        }
    }
}

function ConvertFrom-Epoch {
    param($Value, [double]$PerSecond, [double]$Offset = 0)
    if (-not $Value) { return "" }
    $seconds = [double]$Value / $PerSecond - $Offset
    if ($seconds -le 0) { return "" }
    ([DateTime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)).AddSeconds($seconds).ToString("yyyy-MM-dd HH:mm:ss'Z'")
}
function ConvertFrom-WebKit { param($Value) ConvertFrom-Epoch $Value 1000000 11644473600 }

# Page titles and URLs are attacker-controlled: stop spreadsheet formulas
function Protect-Cell { param($Value) $v = [string]$Value; if ($v -match '^[=+\-@\t\r]') { "'$v" } else { $v } }

function Add-Row {
    param([string]$Table, $Who, [System.Collections.Specialized.OrderedDictionary]$Fields)
    $row = [ordered]@{ user = $Who[0]; browser = $Who[1]; profile = $Who[2] }
    foreach ($key in $Fields.Keys) { $row[$key] = Protect-Cell $Fields[$key] }
    $script:BrowserRows[$Table].Add([PSCustomObject]$row)
}

function Add-Flag {
    param($Who, [string]$Type, [string]$Item, $Reasons, [string]$Time)
    $why = @($Reasons | Where-Object { $_ })
    if ($why.Count) { Add-Row "flagged" $Who ([ordered]@{ type = $Type; item = $Item; reason = ($why -join "; "); time_utc = $Time }) }
}

function Get-UrlReasons {
    param([string]$Url)
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or -not $uri.Host) { return }
    $hostName = $uri.Host.ToLower().Trim('[', ']').TrimEnd('.')
    $parts = $hostName.Split('.')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if ($script:Iocs.Contains(($parts[$i..($parts.Count - 1)] -join '.'))) { "matches indicator list"; break }
    }
    if ($uri.IdnHost -match 'xn--') { "punycode (look-alike) domain" }
    $ip = $null
    if ([Net.IPAddress]::TryParse($hostName, [ref]$ip) -and
        $hostName -notmatch '^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd]|fe80)') {
        "public IP address instead of a domain"
    }
}

function Add-Extension {
    param($Who, $Id, $Name, $Version, $Enabled, $Source, $Installed, $Permissions, [bool]$Sideloaded)
    $perms = @($Permissions | Where-Object { $_ -is [string] } | Sort-Object -Unique)
    Add-Row "extensions" $Who ([ordered]@{ id = $Id; name = $Name; version = $Version; enabled = $Enabled
        source = $Source; installed_utc = $Installed; permissions = ($perms -join " ") })
    $allSites = @($perms | Where-Object { $_ -in '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*' }).Count
    $sensitive = @($perms | Where-Object { $_ -in 'cookies', 'webRequest', 'debugger', 'proxy', 'nativeMessaging' }).Count
    $why = @(
        if ($script:Iocs.Contains(([string]$Id).ToLower())) { "matches indicator list" }
        if ($Sideloaded) { "not installed from the browser's store" }
        if ($allSites -and $sensitive) { "can access all sites plus sensitive APIs" }
    )
    Add-Flag $Who "extension" "$Name ($Id)" $why $Installed
}

function Add-Download {
    param($Who, $Time, $Url, $Referrer, $Target, $Bytes, $Danger)
    Add-Row "downloads" $Who ([ordered]@{ start_utc = $Time; source_url = $Url; referrer = $Referrer
        saved_path = $Target; bytes = $Bytes; danger_type = $Danger })
    $why = @(
        Get-UrlReasons $Url
        Get-UrlReasons $Referrer | ForEach-Object { "referrer $_" }
        if ($Target -match '\.(exe|msi|scr|bat|cmd|ps1|vbs|js|jse|hta|lnk|iso|img|dll|jar|sh|run|deb|rpm|apk|docm|xlsm)$') { "executable or script file" }
        if ($Danger -and $Danger -notin '0', '4') { "browser danger warning (type $Danger)" }
    )
    Add-Flag $Who "download" "$Target <- $Url" $why $Time
}

function Add-Login {
    param($Who, $Site, $User, $Created, $Used, $Times)
    Add-Row "saved_logins" $Who ([ordered]@{ site = $Site; username = $User; created_utc = $Created; last_used_utc = $Used; times_used = $Times })
    Add-Flag $Who "saved_login" $Site (Get-UrlReasons $Site) $Used
}

function Read-ChromiumProfile {
    param($Who, [string]$Dir, [string]$Tag)
    $settings = @{}
    foreach ($file in "Preferences", "Secure Preferences") {
        $node = (Read-Json (Join-Path $Dir $file)).extensions.settings
        if ($node) {
            foreach ($entry in $node.PSObject.Properties) {
                if (-not $settings[$entry.Name]) { $settings[$entry.Name] = @{} }
                foreach ($p in $entry.Value.PSObject.Properties) { $settings[$entry.Name][$p.Name] = $p.Value }
            }
        }
    }
    foreach ($id in $settings.Keys) {
        $info = $settings[$id]
        $loc = $info['location']
        if ($loc -eq 5 -or $id -cnotmatch '^[a-p]{32}$') { continue }   # built-in component
        $folder = [string]$info['path']
        if ($folder -and -not [IO.Path]::IsPathRooted($folder)) { $folder = Join-Path (Join-Path $Dir "Extensions") $folder }
        $man = $info['manifest']
        if (-not $man -and $folder) { $man = Read-Json (Join-Path $folder "manifest.json") }
        if (-not $man) { continue }
        $name = [string]$man.name
        if ($name -match '^__MSG_(.+)__$' -and $folder) {
            $key = $Matches[1]
            $locale = if ($man.default_locale) { $man.default_locale } else { "en" }
            $msg = (Read-Json (Join-Path $folder "_locales\$locale\messages.json")).$key.message
            if ($msg) { $name = $msg }
        }
        $source = switch ($loc) { 1 {"installed"} 4 {"unpacked"} 8 {"command line"} 10 {"policy"} default {"external ($loc)"} }
        if ($info['from_webstore']) { $source += ", web store" }
        $sideloaded = $loc -in 4, 8 -or ($loc -ne 10 -and $info['from_webstore'] -eq $false)
        $perms = @($man.permissions) + @($man.host_permissions) + @($man.content_scripts | ForEach-Object { $_.matches })
        $enabled = if ($info['state'] -eq 0 -or @($info['disable_reasons'] | Where-Object { $_ }).Count) { "no" } else { "yes" }
        $time = if ($info['first_install_time']) { $info['first_install_time'] } else { $info['install_time'] }
        Add-Extension $Who $id $name $man.version $enabled $source (ConvertFrom-WebKit $time) $perms $sideloaded
    }

    $history = Join-Path $Dir "History"
    Read-BrowserDb $history "SELECT v.visit_time, u.url, u.title, u.visit_count FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time" "${Tag}_History" |
        ForEach-Object {
            $when = ConvertFrom-WebKit $_[0]
            Add-Row "history" $Who ([ordered]@{ visit_utc = $when; url = $_[1]; title = $_[2]; visit_count = $_[3] })
            Add-Flag $Who "visit" $_[1] (Get-UrlReasons $_[1]) $when
        }
    Read-BrowserDb $history "SELECT d.start_time, (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1), d.referrer, d.target_path, d.total_bytes, d.danger_type FROM downloads d ORDER BY d.start_time" |
        ForEach-Object { Add-Download $Who (ConvertFrom-WebKit $_[0]) $_[1] $_[2] $_[3] $_[4] $_[5] }
    # password_value is deliberately not selected
    foreach ($db in "Login Data", "Login Data For Account") {
        Read-BrowserDb (Join-Path $Dir $db) "SELECT origin_url, username_value, date_created, date_last_used, times_used FROM logins WHERE blacklisted_by_user = 0" |
            ForEach-Object { Add-Login $Who $_[0] $_[1] (ConvertFrom-WebKit $_[2]) (ConvertFrom-WebKit $_[3]) $_[4] }
    }
}

function Read-FirefoxProfile {
    param($Who, [string]$Dir, [string]$Tag)
    foreach ($a in (Read-Json (Join-Path $Dir "extensions.json")).addons) {
        if ($a.type -ne "extension" -or $a.location -like "app-builtin*" -or $a.location -like "app-system*") { continue }
        $perms = @($a.userPermissions.permissions) + @($a.userPermissions.origins)
        $enabled = if ($a.active) { "yes" } else { "no" }
        $unsigned = $null -ne $a.signedState -and $a.signedState -le 0
        Add-Extension $Who $a.id $a.defaultLocale.name $a.version $enabled "$($a.location) $($a.sourceURI)" (ConvertFrom-Epoch $a.installDate 1000) $perms $unsigned
    }
    $places = Join-Path $Dir "places.sqlite"
    Read-BrowserDb $places "SELECT v.visit_date, p.url, p.title, p.visit_count FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date" "${Tag}_places.sqlite" |
        ForEach-Object {
            $when = ConvertFrom-Epoch $_[0] 1000000
            Add-Row "history" $Who ([ordered]@{ visit_utc = $when; url = $_[1]; title = $_[2]; visit_count = $_[3] })
            Add-Flag $Who "visit" $_[1] (Get-UrlReasons $_[1]) $when
        }
    Read-BrowserDb $places "SELECT a.dateAdded, p.url, a.content FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI'" |
        ForEach-Object { Add-Download $Who (ConvertFrom-Epoch $_[0] 1000000) $_[1] "" $_[2] "" "" }
    foreach ($e in (Read-Json (Join-Path $Dir "logins.json")).logins) {
        Add-Login $Who $e.hostname "(encrypted by Firefox)" (ConvertFrom-Epoch $e.timeCreated 1000) (ConvertFrom-Epoch $e.timeLastUsed 1000) $e.timesUsed
    }
}

function Get-BrowserArtifacts {
    if (-not $BrowserArtifacts) { return }
    Write-Section "15. BROWSER ARTIFACTS"
    if (-not ("ForensicSqlite" -as [type])) {
        try { Add-Type -TypeDefinition $SqliteSource -ErrorAction Stop }
        catch { Write-Log "SQLite support failed to load: history and logins will be missing" "ERROR" }
    }
    $script:Iocs = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($IocFile) {
        Get-Content -LiteralPath $IocFile | ForEach-Object { $_.Trim().ToLower() } |
            Where-Object { $_ -and -not $_.StartsWith('#') } | ForEach-Object { [void]$script:Iocs.Add($_) }
    }
    $script:BrowserRows = @{}
    foreach ($name in "extensions", "history", "downloads", "saved_logins", "flagged") {
        $script:BrowserRows[$name] = New-Object 'System.Collections.Generic.List[object]'
    }

    $roots = @{
        "Chrome" = "AppData\Local\Google\Chrome\User Data"
        "Edge"   = "AppData\Local\Microsoft\Edge\User Data"
        "Brave"  = "AppData\Local\BraveSoftware\Brave-Browser\User Data"
        "Firefox" = "AppData\Roaming\Mozilla\Firefox\Profiles"
    }
    $count = 0
    foreach ($userDir in Get-ChildItem -LiteralPath $UsersRoot -Directory -Force) {
        foreach ($browser in $roots.Keys) {
            $root = Join-Path $userDir.FullName $roots[$browser]
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($dir in Get-ChildItem -LiteralPath $root -Directory -Force) {
                $markers = if ($browser -eq "Firefox") { "places.sqlite", "extensions.json" } else { "Preferences", "History" }
                if (-not ($markers | Where-Object { Test-Path -LiteralPath (Join-Path $dir.FullName $_) })) { continue }
                $count++
                $who = @($userDir.Name, $browser, $dir.Name)
                $tag = ("$($userDir.Name)_${browser}_$($dir.Name)_$count") -replace '[^\w.\-]', '_'
                try {
                    if ($browser -eq "Firefox") { Read-FirefoxProfile $who $dir.FullName $tag }
                    else { Read-ChromiumProfile $who $dir.FullName $tag }
                } catch {
                    Add-Content -Path $ReportFile -Value "  [!] $($who -join ' '): $($_.Exception.Message)"
                }
            }
        }
    }

    Add-Content -Path $ReportFile -Value "`nBrowser profiles found: $count | Indicators loaded: $($script:Iocs.Count)"
    foreach ($name in "extensions", "history", "downloads", "saved_logins", "flagged") {
        Save-Table $script:BrowserRows[$name].ToArray() "15_browser_$name.csv" "Browser $name"
    }
    Add-Content -Path $ReportFile -Value "`nFlagged items need analyst review; a flag alone does not prove malice."
    $script:BrowserRows["flagged"] | Select-Object -Last 200 | ForEach-Object {
        Add-Content -Path $ReportFile -Value "  [FLAG] $($_.user)/$($_.browser)/$($_.profile) $($_.type): $($_.item) -- $($_.reason) $($_.time_utc)"
    }
}

# --- 16. PERSISTENCE & BACKDOOR CHECKS --------------------------------------
# Command lines worth a second look when they appear in something that runs by itself
$script:SuspectCommand = '(?i)\s-e(nc?|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|Invoke-Expression|\bIEX\b|\bmshta(\.exe)?\b|regsvr32.*/i:\s*http|rundll32.*javascript:|-w(indowstyle)?\s+hidden|\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\\$Recycle\.Bin\\'

# The program or library a command line starts, as a full path when it can be found
function Get-CommandTarget {
    param([string]$Command)
    $text = [Environment]::ExpandEnvironmentVariables($Command).Trim()
    if (-not $text) { return "" }
    $text = $text -replace '^\\\?\?\\', '' -replace '^\\?SystemRoot\\', "$env:SystemRoot\" -replace '^System32\\', "$env:SystemRoot\System32\"
    if ($text -match '^"([^"]+)"') { $path = $Matches[1] }
    elseif ($text -match '^(.+?\.(exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js|lnk))(\s|,|$)') { $path = $Matches[1] }
    else { $path = ($text -split '[\s,]')[0] }
    if ($path -notmatch '[\\/]') {
        foreach ($dir in "$env:SystemRoot\System32", $env:SystemRoot) {
            foreach ($name in $path, "$path.exe", "$path.dll") {
                $candidate = Join-Path $dir $name
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
            }
        }
    }
    return $path
}

# Record one persistence entry. FlaggedOnly keeps ordinary services and tasks out
function Add-Persistence {
    param([string]$Category, [string]$Location, [string]$Name, [string]$Value,
          [string]$Target, [string[]]$Reasons, [switch]$CheckFile, [switch]$FlaggedOnly)
    $why = @($Reasons | Where-Object { $_ })
    if ($Value -match $script:SuspectCommand) { $why += "suspicious command" }
    $hash = ""; $signature = ""; $modified = ""
    if ($Target -and (Test-Path -LiteralPath $Target -PathType Leaf)) {
        $info = $script:FileInfoCache[$Target]
        if (-not $info) {
            $info = @{
                Hash      = (Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash
                Signature = [string](Get-AuthenticodeSignature -LiteralPath $Target).Status
                Modified  = ConvertTo-UtcString (Get-Item -LiteralPath $Target -Force).LastWriteTime
            }
            $script:FileInfoCache[$Target] = $info
        }
        $hash = $info.Hash; $signature = $info.Signature; $modified = $info.Modified
        if ($CheckFile -and $Target -match '\.(exe|dll|sys|com|scr)$' -and $signature -ne "Valid") {
            $why += "binary without a valid signature ($signature)"
        }
    }
    if ($FlaggedOnly -and -not $why.Count) { return }
    $script:Persistence.Add([PSCustomObject]@{
        Category      = $Category
        Location      = $Location
        Name          = Protect-Cell $Name
        Value         = Protect-Cell $Value
        Target        = Protect-Cell $Target
        SHA256        = $hash
        Signature     = $signature
        ModifiedUtc   = $modified
        ReviewReasons = ($why -join "; ")
    })
}

# All values of a registry key as name/value pairs
function Get-RegistryValues {
    param([string]$Path)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $key) { return }
    foreach ($name in $key.GetValueNames()) {
        [PSCustomObject]@{ Name = $name; Value = (@($key.GetValue($name)) -join " ") }
    }
}

# HKLM plus the hive of every user who is currently loaded. Other users' hives
# are not mounted because mounting one writes to it.
function Get-PersistenceRegistry {
    $roots = @("HKLM:\SOFTWARE", "HKLM:\SOFTWARE\WOW6432Node")
    foreach ($sid in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue).PSChildName) {
        if ($sid -match '^S-1-(5-21|12-1)-[\d-]+$') { $roots += "Registry::HKEY_USERS\$sid\SOFTWARE" }
    }
    foreach ($root in $roots) {
        foreach ($sub in "Run", "RunOnce", "RunOnceEx", "Policies\Explorer\Run") {
            $path = "$root\Microsoft\Windows\CurrentVersion\$sub"
            foreach ($v in (Get-RegistryValues $path)) {
                Add-Persistence "Run key" $path $v.Name $v.Value (Get-CommandTarget $v.Value) -CheckFile
            }
        }

        # Winlogon: only the stock shell and userinit are expected
        $path = "$root\Microsoft\Windows NT\CurrentVersion\Winlogon"
        foreach ($v in (Get-RegistryValues $path | Where-Object { $_.Name -in "Shell", "Userinit", "Taskman", "AppSetup" })) {
            $stock = ($v.Name -eq "Shell" -and $v.Value -match '^explorer\.exe$') -or
                     ($v.Name -eq "Userinit" -and $v.Value -match '^[A-Z]:\\Windows\\system32\\userinit\.exe,?$')
            $why = if (-not $stock -and $v.Value) { "non-default Winlogon $($v.Name)" }
            Add-Persistence "Winlogon" $path $v.Name $v.Value (Get-CommandTarget $v.Value) $why
        }

        # A debugger or monitor process runs instead of, or after, the named program
        $ifeo = "$root\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        foreach ($key in (Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)) {
            foreach ($v in (Get-RegistryValues $key.PSPath | Where-Object { $_.Name -eq "Debugger" })) {
                Add-Persistence "Image File Execution Options" "$ifeo\$($key.PSChildName)" $v.Name $v.Value (Get-CommandTarget $v.Value) "program launch is redirected" -CheckFile
            }
        }
        $exit = "$root\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
        foreach ($key in (Get-ChildItem -LiteralPath $exit -ErrorAction SilentlyContinue)) {
            foreach ($v in (Get-RegistryValues $key.PSPath | Where-Object { $_.Name -eq "MonitorProcess" })) {
                Add-Persistence "SilentProcessExit" "$exit\$($key.PSChildName)" $v.Name $v.Value (Get-CommandTarget $v.Value) "runs when a program exits" -CheckFile
            }
        }

        # DLLs forced into every program that loads user32
        $path = "$root\Microsoft\Windows NT\CurrentVersion\Windows"
        foreach ($v in (Get-RegistryValues $path | Where-Object { $_.Name -eq "AppInit_DLLs" -and $_.Value.Trim() })) {
            Add-Persistence "AppInit DLL" $path $v.Name $v.Value (Get-CommandTarget $v.Value) "DLL injected into programs" -CheckFile
        }

        foreach ($key in (Get-ChildItem -LiteralPath "$root\Microsoft\Active Setup\Installed Components" -ErrorAction SilentlyContinue)) {
            $stub = [string]$key.GetValue("StubPath")
            if ($stub) { Add-Persistence "Active Setup" $key.Name "StubPath" $stub (Get-CommandTarget $stub) -CheckFile -FlaggedOnly }
        }
    }

    foreach ($v in (Get-RegistryValues "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls")) {
        Add-Persistence "AppCert DLL" "Session Manager\AppCertDlls" $v.Name $v.Value (Get-CommandTarget $v.Value) "DLL injected into new processes" -CheckFile
    }
    # Password filters and authentication packages load inside LSASS
    $lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    $stockPackages = "msv1_0", "scecli", "rassfm", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", '""'
    foreach ($v in (Get-RegistryValues $lsa | Where-Object { $_.Name -in "Security Packages", "Authentication Packages", "Notification Packages" })) {
        foreach ($package in ($v.Value -split '\s+' | Where-Object { $_ })) {
            $why = if ($package -notin $stockPackages) { "non-default package loaded into LSASS" }
            Add-Persistence "LSA package" $lsa $v.Name $package (Get-CommandTarget $package) $why -CheckFile
        }
    }
    foreach ($v in (Get-RegistryValues "HKLM:\SOFTWARE\Microsoft\NetSh")) {
        Add-Persistence "Netsh helper" "HKLM:\SOFTWARE\Microsoft\NetSh" $v.Name $v.Value (Get-CommandTarget $v.Value) -CheckFile
    }
    foreach ($key in (Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors" -ErrorAction SilentlyContinue)) {
        $driver = [string]$key.GetValue("Driver")
        if ($driver) { Add-Persistence "Print monitor" $key.Name "Driver" $driver (Get-CommandTarget $driver) -CheckFile }
    }
}

# Accessibility programs can be started from the logon screen without signing in
function Get-PersistenceAccessibility {
    $cmdHash = (Get-FileHash -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Algorithm SHA256).Hash
    foreach ($name in "sethc", "utilman", "osk", "magnify", "narrator", "displayswitch", "atbroker") {
        $path = "$env:SystemRoot\System32\$name.exe"
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $why = if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $cmdHash) { "replaced with a copy of cmd.exe" }
        Add-Persistence "Accessibility binary" $path "$name.exe" "" $path $why -CheckFile
    }
}

function Get-PersistenceFiles {
    # Startup folders of every user and of all users
    $folders = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    $profiles = @(Get-ChildItem -LiteralPath $UsersRoot -Directory -Force -ErrorAction SilentlyContinue)
    $folders += $profiles | ForEach-Object { "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in $folders) {
        foreach ($file in (Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" })) {
            $target = $file.FullName; $value = $file.FullName
            if ($file.Extension -eq ".lnk" -and $shell) {
                $link = $shell.CreateShortcut($file.FullName)   # reading does not save
                if ($link.TargetPath) { $target = $link.TargetPath; $value = "$($link.TargetPath) $($link.Arguments)" }
            }
            Add-Persistence "Startup folder" $folder $file.Name $value $target "starts at logon; confirm it is expected" -CheckFile
        }
    }

    # PowerShell profiles run each time PowerShell starts
    $profileFiles = @("$env:SystemRoot\System32\WindowsPowerShell\v1.0\profile.ps1",
                      "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
                      "$env:ProgramFiles\PowerShell\7\profile.ps1")
    foreach ($user in $profiles) {
        foreach ($dir in "Documents\WindowsPowerShell", "Documents\PowerShell") {
            foreach ($name in "profile.ps1", "Microsoft.PowerShell_profile.ps1") {
                $profileFiles += "$($user.FullName)\$dir\$name"
            }
        }
    }
    foreach ($path in $profileFiles) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $text = Get-Content -LiteralPath $path -Raw -ErrorAction SilentlyContinue
            $why = if ($text -match $script:SuspectCommand) { "suspicious command in profile" }
            Add-Persistence "PowerShell profile" $path (Split-Path $path -Leaf) (Get-Text $text) $path $why
        }
    }

    # OpenSSH server keys
    $keyFiles = @("$env:ProgramData\ssh\administrators_authorized_keys")
    $keyFiles += $profiles | ForEach-Object { "$($_.FullName)\.ssh\authorized_keys" }
    foreach ($path in $keyFiles) {
        foreach ($line in (Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)) {
            if ($line -match '^\s*(#|$)') { continue }
            $why = if ($path -like "*administrators_authorized_keys") { "key grants administrator access" } else { "key grants remote access" }
            Add-Persistence "SSH authorized key" $path "" $line "" $why
        }
    }
    $config = "$env:ProgramData\ssh\sshd_config"
    foreach ($line in (Get-Content -LiteralPath $config -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*(AuthorizedKeysCommand|PermitEmptyPasswords\s+yes|ForceCommand|TrustedUserCAKeys)') {
            Add-Persistence "SSH server setting" $config $Matches[1] $line.Trim() "" "changes who can log in"
        }
    }
}

# Permanent WMI subscriptions run code when an event occurs
function Get-PersistenceWmi {
    $ns = "root\subscription"
    foreach ($filter in (Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction SilentlyContinue)) {
        Add-Persistence "WMI event filter" $ns $filter.Name $filter.Query ""
    }
    foreach ($consumer in (Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
        $class = $consumer.CimClass.CimClassName
        $value = switch ($class) {
            "CommandLineEventConsumer"  { "$($consumer.ExecutablePath) $($consumer.CommandLineTemplate)" }
            "ActiveScriptEventConsumer" { "$($consumer.ScriptFileName) $($consumer.ScriptText)" }
            default                     { "" }
        }
        $why = if ($class -in "CommandLineEventConsumer", "ActiveScriptEventConsumer") { "WMI subscription runs a command or script" }
        Add-Persistence "WMI $class" $ns $consumer.Name (Get-Text $value 2000) (Get-CommandTarget $value) $why
    }
    foreach ($binding in (Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue)) {
        Add-Persistence "WMI binding" $ns "$($binding.Consumer.Name)" "filter $($binding.Filter.Name)" ""
    }
}

# Only services and tasks with something to review; the full lists are in 13b and 06b
function Get-PersistenceServicesAndTasks {
    foreach ($service in (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $target = Get-CommandTarget $service.PathName
        Add-Persistence "Service" $service.StartName $service.Name $service.PathName $target -CheckFile -FlaggedOnly
        # svchost services keep their real code in a DLL
        if ($target -like "*\svchost.exe") {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $dll = (Get-ItemProperty -LiteralPath "$key\Parameters" -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
            if (-not $dll) { $dll = (Get-ItemProperty -LiteralPath $key -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll }
            if ($dll) { Add-Persistence "Service DLL" $key $service.Name $dll (Get-CommandTarget $dll) -CheckFile -FlaggedOnly }
        }
    }
    foreach ($task in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        foreach ($action in $task.Actions) {
            if (-not $action.Execute) { continue }
            $value = "$($action.Execute) $($action.Arguments)"
            Add-Persistence "Scheduled task" $task.TaskPath $task.TaskName $value (Get-CommandTarget $action.Execute) -CheckFile -FlaggedOnly
        }
    }
}

# Server-side scripts that pass request data to code execution
function Get-PersistenceWebShells {
    if ($SkipLargeScans) { return }
    $root = "$env:SystemDrive\inetpub\wwwroot"
    if (-not (Test-Path -LiteralPath $root)) { return }
    $pattern = '(?i)(eval|assert|system|exec|shell_exec|passthru)\s*\([^;]*(\$_(GET|POST|REQUEST|COOKIE)|base64_decode)|eval\s*\(\s*Request|Process\.Start\([^;]*Request|ProcessStartInfo[^;]*Request|WScript\.Shell'
    Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -match '^\.(aspx|ashx|asmx|asp|php|jsp|cshtml)$' -and $_.Length -lt 2MB } |
        ForEach-Object {
            $hit = Select-String -LiteralPath $_.FullName -Pattern $pattern | Select-Object -First 1
            if ($hit) { Add-Persistence "Web shell pattern" $_.DirectoryName $_.Name (Get-Text $hit.Line) $_.FullName "request data reaches code execution" }
        }
}

function Get-PersistenceArtifacts {
    Write-Section "16. PERSISTENCE & BACKDOOR CHECKS"
    $script:Persistence   = New-Object System.Collections.Generic.List[object]
    $script:FileInfoCache = @{}
    foreach ($check in "Registry", "Accessibility", "Files", "Wmi", "ServicesAndTasks", "WebShells") {
        Write-Log "Checking persistence: $check"
        try { & "Get-Persistence$check" }
        catch {
            Add-Content -Path $ReportFile -Value "  [Persistence check $check failed: $($_.Exception.Message)]"
            Write-Log "  Persistence check $check failed: $($_.Exception.Message)" "WARN"
        }
    }
    Save-Table $script:Persistence "16_persistence.csv" "Persistence entries"
    $review = @($script:Persistence | Where-Object { $_.ReviewReasons })
    Add-Content -Path $ReportFile -Value "`n[Persistence entries needing review] $($review.Count)"
    foreach ($row in $review) {
        Add-Content -Path $ReportFile -Value "  [REVIEW] $($row.Category): $($row.Location) $($row.Name)`n      WHY: $($row.ReviewReasons)`n      $(Get-Text $row.Value)"
    }
    Write-Log "  -> $($review.Count) entries to review"
}

# --- SUMMARY REPORT ---------------------------------------------------------
function Write-Summary {
    Write-Section "COLLECTION SUMMARY"

    $csvFiles = Get-ChildItem $CsvDir -Filter "*.csv" -ErrorAction SilentlyContinue
    $totalEvents = 0
    $csvFiles | ForEach-Object {
        $count = (Import-Csv $_.FullName -ErrorAction SilentlyContinue | Measure-Object).Count
        $totalEvents += $count
    }

    $summary = @"
================================================================================
  FORENSIC COLLECTION SUMMARY
  Host         : $HostName
  Install Date : $($script:InstallDate)
  Collected    : $(Get-UtcNow)
  Analyst      : $env:USERNAME
  Run As Admin : $isAdmin$(if (-not $isAdmin) { "  *** INCOMPLETE: Security log (logons, process creation) not collected ***" })
================================================================================

OUTPUT FILES:
  Report  : $ReportFile
  CSVs    : $CsvDir  ($($csvFiles.Count) files)
  Summary : $SummaryFile

STATISTICS:
  Total Parsed Events      : $totalEvents
  Local Users              : $((Get-LocalUser -EA SilentlyContinue | Measure-Object).Count)
  Running Processes        : $((Get-Process -EA SilentlyContinue | Measure-Object).Count)
  Running Services         : $((Get-Service -EA SilentlyContinue | Where-Object {$_.Status -eq "Running"} | Measure-Object).Count)
  Listening Ports          : $((Get-NetTCPConnection -State Listen -EA SilentlyContinue | Measure-Object).Count)
  Scheduled Tasks          : $((Get-ScheduledTask -EA SilentlyContinue | Measure-Object).Count)
  Installed Software       : $((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -EA SilentlyContinue | Where-Object {$_.DisplayName} | Measure-Object).Count)

CSV FILES GENERATED:
$($csvFiles | ForEach-Object { "  $($_.Name) ($($_.Length / 1KB -as [int]) KB)" } | Out-String)
================================================================================
"@

    Set-Content -Path $SummaryFile -Value $summary
    Write-Host $summary -ForegroundColor Green
    Add-Content -Path $ReportFile -Value $summary
}

# --- DISCLAIMER -------------------------------------------------------------
function Show-Disclaimer {
    $border = "=" * 76
    Write-Host ""
    Write-Host $border -ForegroundColor Red
    Write-Host "  (!)  LEGAL DISCLAIMER - READ BEFORE PROCEEDING  (!)" -ForegroundColor Red
    Write-Host $border -ForegroundColor Red
    Write-Host ""
    Write-Host "  This tool is intended EXCLUSIVELY for:" -ForegroundColor Yellow
    Write-Host "    - Authorized forensic investigations" -ForegroundColor White
    Write-Host "    - Incident response on systems you OWN or have WRITTEN authorization" -ForegroundColor White
    Write-Host "      to analyze" -ForegroundColor White
    Write-Host "    - Security audits with documented written authorization" -ForegroundColor White
    Write-Host ""
    Write-Host "  UNAUTHORIZED USE is a criminal offense under:" -ForegroundColor Yellow
    Write-Host "    - Nepal Cyber Security Act 2082 (B.S.)" -ForegroundColor White
    Write-Host "    - Electronic Transactions Act 2063 (Nepal)" -ForegroundColor White
    Write-Host "    - Computer Fraud and Abuse Act - CFAA (United States)" -ForegroundColor White
    Write-Host "    - Computer Misuse Act 1990 (United Kingdom)" -ForegroundColor White
    Write-Host "    - Equivalent cybercrime statutes in your jurisdiction" -ForegroundColor White
    Write-Host ""
    Write-Host "  By proceeding, you CONFIRM that:" -ForegroundColor Yellow
    Write-Host "    [1] You have explicit WRITTEN authorization to collect logs from this system" -ForegroundColor White
    Write-Host "    [2] Collected evidence will be handled per your organization's procedures" -ForegroundColor White
    Write-Host "    [3] You accept FULL legal responsibility for this collection activity" -ForegroundColor White
    Write-Host ""
    Write-Host "  Vairav Technology Security Pvt. Ltd. accepts NO liability for" -ForegroundColor DarkGray
    Write-Host "  unauthorized or improper use of this tool." -ForegroundColor DarkGray
    Write-Host ""
    Write-Host $border -ForegroundColor Red
    Write-Host ""
    Write-Host ("  Target Host : {0} ({1})" -f $env:COMPUTERNAME,
        ((Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
          Where-Object { $_.IPAddress -notmatch "^127\." } | Select-Object -First 1).IPAddress)) -ForegroundColor Cyan
    Write-Host ("  Run By      : {0}\{1} at {2} UTC" -f $env:USERDOMAIN, $env:USERNAME,
        ([DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss"))) -ForegroundColor Cyan
    Write-Host ""

    $confirm = Read-Host "  Do you have written authorization to collect logs from this system? [yes/NO]"
    if ($confirm.Trim().ToLower() -ne "yes") {
        Write-Host ""
        Write-Host "[ABORTED] Authorization not confirmed. No data collected. Exiting." -ForegroundColor Red
        Write-Host ""
        exit 1
    }

    Write-Host ""
    Write-Host "[[OK]] Authorization confirmed. Recording analyst acceptance..." -ForegroundColor Green
    Write-Host ""

    # Return acceptance record object - written to disk after output dir is created
    return [PSCustomObject]@{
        AcceptedBy   = "$env:USERDOMAIN\$env:USERNAME"
        AcceptedAt   = (Get-UtcNow)
        Host         = $env:COMPUTERNAME
        HostIP       = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Where-Object { $_.IPAddress -notmatch "^127\." } | Select-Object -First 1).IPAddress
        Script       = "forensic_windows_log_collector.ps1 v3.0"
        Purpose      = "Forensic log collection - authorized use only"
    }
}

# --- MAIN -------------------------------------------------------------------
Write-Banner
$DisclaimerRecord = Show-Disclaimer

# Check admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Log "WARNING: Not running as Administrator. Many security/auth logs will be inaccessible." "WARN"
    Write-Log "Re-run: Start-Process PowerShell -Verb RunAs" "WARN"
}

# Write disclaimer acceptance record to output directory
$disclaimerFile = Join-Path $OutputPath "DISCLAIMER_ACCEPTANCE.txt"
@"
DISCLAIMER ACCEPTANCE RECORD
=============================
Accepted By : $($DisclaimerRecord.AcceptedBy)
Accepted At : $($DisclaimerRecord.AcceptedAt)
Host        : $($DisclaimerRecord.Host) ($($DisclaimerRecord.HostIP))
Script      : $($DisclaimerRecord.Script)
Purpose     : $($DisclaimerRecord.Purpose)
"@ | Set-Content -Path $disclaimerFile -Encoding UTF8

# Write report header
Set-Content -Path $ReportFile -Value @"
================================================================================
  FORENSIC LOG COLLECTION REPORT - WINDOWS
  Host         : $HostName
  Collected By : forensic_windows_log_collector.ps1 v3.0
  Collection   : $(Get-UtcNow)
  Analyst      : $env:USERNAME
  Run As Admin : $isAdmin
================================================================================
"@

Get-MemoryImage
Get-VolatileData
Get-InstallDate
Get-SecurityLogs
Get-SystemLogs
Get-ApplicationLogs
Get-PowerShellLogs
Get-TaskSchedulerLogs
Get-NetworkLogs
Get-RDPLogs
Get-DefenderLogs
Get-WMIAndAppLockerLogs
Get-USBLogs
Get-UserAccountInfo
Get-ProcessServiceSnapshot
Get-InstalledSoftware
Get-BrowserArtifacts
Get-PersistenceArtifacts
Write-Summary

Write-Host ""
Write-Log "Collection complete."
Write-Log "Report : $ReportFile"
Write-Log "CSVs   : $CsvDir"
Write-Log "Summary: $SummaryFile"
Write-Host ""
$hashFile = Join-Path $OutputPath "HASHES.csv"
Get-ChildItem $OutputPath -Recurse -File | Where-Object { $_.FullName -ne $hashFile } |
    Get-FileHash -Algorithm SHA256 | Export-Csv $hashFile -NoTypeInformation -Encoding UTF8
Write-Log "Hashes : $hashFile"
Write-Host "    Compress-Archive -Path '$OutputPath' -DestinationPath 'Forensic_${HostName}_${Timestamp}.zip'" -ForegroundColor White
