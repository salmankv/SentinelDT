<#
  SentinelDT v2.2 for Windows Server
  Free, open source (MIT licence). Runs as a scheduled task, no install of other software needed.

  What it does
  1. Login bans: bans an IP for 24 hours after 3 failed logins in 10 minutes (Windows/RDP event 4625,
     RDP event 140, SQL Server event 18456), permanent on the 3rd ban. Password spray: when one user name
     fails from many different IPs, all of those IPs are banned. Optional extra sources: FTP and IIS logs,
     MySQL error log, WinRM.
  2. Login alerts: warns when someone logs in over RDP from an IP that user never used before.
  3. Geo-block (off by default): allow only some countries, or block some countries.
  4. Ransomware guard (off by default): bait files (also .bak/.trn bait in SQL backup folders), mass and
     slow file change windows, a file type check (a .bak, .mdf or .docx that no longer looks like one),
     known ransomware file extensions and ransom note names, and an alert when SQL Server is stopped.
  5. Backup deletion watch: blocks whoever runs commands that delete shadow copies or backups
     (vssadmin delete shadows, wbadmin delete, bcdedit recoveryenabled no, ...).
  6. Cover-up watch: alerts when an event log is cleared, a new admin is added or Defender is turned off.
  7. Defender check: reports when Defender protection is off.
  8. Self-protection: a hidden protected copy in C:\ProgramData\SentinelDT, self-repair every 5 minutes
     and at boot, and a heartbeat event every 5 minutes for your monitoring.

  SentinelDT sends nothing anywhere. The only downloads are the free country database when geo-block is on.

  Commands (PowerShell as Administrator)
    .\sentineldt.ps1 -Install                        install or update (keeps your settings and bans)
    C:\SentinelDT\sentineldt.ps1 -Status             show bans and what is on
    C:\SentinelDT\sentineldt.ps1 -Unban 1.2.3.4
    C:\SentinelDT\sentineldt.ps1 -Whitelist 1.2.3.4  (or a range like 203.0.113.0/24)
    C:\SentinelDT\sentineldt.ps1 -RemoveWhitelist 1.2.3.4
    C:\SentinelDT\sentineldt.ps1 -GeoUpdate          rebuild geo-block rules now
    C:\SentinelDT\sentineldt.ps1 -Defender           check Defender now
    C:\SentinelDT\sentineldt.ps1 -Repair             run the self-repair check now
    C:\SentinelDT\sentineldt.ps1 -Uninstall          remove tasks, firewall rules and bait files (keeps data)

  Files in C:\SentinelDT: config.json (all settings), state.json (bans), ban.log, status files.
  Protected copy: C:\ProgramData\SentinelDT (hidden). To change the script, run the new one with -Install;
  a script edited in place is put back by the self-repair.

  Event log (Application log, source SentinelDT), for Zabbix, Pulse, PRTG or any monitoring tool:
    1001 = 24h ban              1002 = permanent ban          1003 = unban
    1004 = install / whitelist  1005 = RANSOMWARE detected    1006 = geo-block rules updated
    1007 = geo-block NOT applied or failed                    1008 = Defender protection problem
    1009 = Defender OK          1010 = SentinelDT error (for example config.json is not valid)
    1011 = self-repair put something back (Error)             1012 = heartbeat (every 5 minutes)
    1013 = self-repair FAILED (Error)                         1014 = SQL Server service stopped
    1015 = password spray (one user name from many IPs)       1016 = login from a new IP
    1017 = backup or shadow copy deletion command (Error)
    1018 = event log cleared, new admin or Defender turned off (Error)
  Alert when 1012 has not arrived for 15 minutes: SentinelDT was stopped or removed.

  Needs Windows PowerShell 5.1 (Windows Server 2016 or newer recommended), run as Administrator.
  IP-to-country data (DbIpLite source): DB-IP.com, licensed CC BY 4.0.
#>

param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Run,
    [switch]$Status,
    [string]$Unban,
    [string]$Whitelist,
    [string]$RemoveWhitelist,
    [switch]$GeoUpdate,
    [switch]$Defender,
    [switch]$Guard,
    [switch]$Repair,
    [switch]$Scheduled,
    [switch]$Force
)

$Version = '2.2'

# ---------------- fixed paths and names ----------------
$Dir                = 'C:\SentinelDT'
$ScriptPath         = Join-Path $Dir 'sentineldt.ps1'
$ConfigFile         = Join-Path $Dir 'config.json'
$LastGoodConfig     = Join-Path $Dir 'config.lastgood.json'
$StateFile          = Join-Path $Dir 'state.json'
$WhitelistFile      = Join-Path $Dir 'whitelist.txt'      # v1 file, moved into config.json on install
$LogFile            = Join-Path $Dir 'ban.log'
$GeoDir             = Join-Path $Dir 'geo'
$GeoStatusFile      = Join-Path $Dir 'geo-status.json'
$GuardStatusFile    = Join-Path $Dir 'guard-status.json'
$DefenderStatusFile = Join-Path $Dir 'defender-status.json'
$WatchStatusFile    = Join-Path $Dir 'watch-status.json'
$SprayStatusFile    = Join-Path $Dir 'spray-status.json'
$SourcesStatusFile  = Join-Path $Dir 'sources-status.json'
$KnownLoginsFile    = Join-Path $Dir 'known-logins.json'
$HeartbeatFile      = Join-Path $Dir 'heartbeat.json'
$BackupDir          = 'C:\ProgramData\SentinelDT'
$BackupScript       = Join-Path $BackupDir 'sentineldt.ps1'
$BackupConfig       = Join-Path $BackupDir 'config.json'
$BackupState        = Join-Path $BackupDir 'state.json'
$ChecksumFile       = Join-Path $BackupDir 'checksums.json'
$RepairTask         = 'SentinelDT-Repair'
$MainMutex          = 'Global\SentinelDTMutex'
$GeoMutex           = 'Global\SentinelDTGeoMutex'
$GuardMutex         = 'Global\SentinelDTGuardMutex'
$RepairMutex        = 'Global\SentinelDTRepairMutex'
$DefenderChannel    = 'Microsoft-Windows-Windows Defender/Operational'
$GuardSources       = @('Ransomware', 'BackupDelete', 'SqlStop')
$AuditLogon         = '{0CCE9215-69AE-11D9-BED3-505054503030}'
$AuditFileSystem    = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$AuditProcess       = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$AuditUserMgmt      = '{0CCE9235-69AE-11D9-BED3-505054503030}'
$AuditGroupMgmt     = '{0CCE9237-69AE-11D9-BED3-505054503030}'
$TaskName           = 'SentinelDT'
$GuardTask          = 'SentinelDT-Guard'
$GeoTask            = 'SentinelDT-Geo'
$RuleGroup          = 'SentinelDT'
$GeoGroup           = 'SentinelDT-Geo'
$RwGroup            = 'SentinelDT-Ransomware'
$EventSource        = 'SentinelDT'
$RdpChannel         = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'
$IpsPerRule         = 1000
$MaxEvents          = 5000

# Defender anti-ransomware ASR rules
$AsrRansomwareRules = [ordered]@{
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Use advanced protection against ransomware'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
}

$CanaryText = 'SentinelDT bait file. Do not open, edit, move, rename or delete this file. Any change to it is treated as a ransomware attack and blocks the account that made it.'

$ProgressPreference = 'SilentlyContinue'
$script:GuardSuppressUntil = [datetime]::MinValue
Add-Type -AssemblyName System.Numerics
$BI    = [System.Numerics.BigInteger]
$MaxV4 = $BI::Subtract($BI::Pow(2, 32), $BI::One)
$MaxV6 = $BI::Subtract($BI::Pow(2, 128), $BI::One)

# ===================== DEFAULT SETTINGS (config.json) =====================

function Get-DefaultConfig {
    return [ordered]@{
        '_about'     = 'SentinelDT settings. Edit and save; changes apply within 5 minutes. Use true/false without quotes. Check with: C:\SentinelDT\sentineldt.ps1 -Status'
        '_whitelist' = 'IPs or ranges (like 203.0.113.0/24) that are never banned for failed logins or geo-blocked. Add your own office or home IP before turning on geo-blocking.'
        Whitelist    = @()
        LoginBan     = [ordered]@{
            '_help'            = 'Ban an IP after failed logins. IncludePrivateIps=true also bans LAN addresses (10.x, 172.16-31.x, 192.168.x). Spray = one user name failing from SprayDistinctIps different IPs within SprayWindowMinutes. FTP, IIS, MySQL and WinRM sources are off by default. MySQL needs log_error_verbosity=3 and MySqlErrorLog set to the error log file.'
            Enabled            = $true
            Threshold          = 3
            WindowMinutes      = 10
            BanHours           = 24
            PermanentAfterBans = 3
            WatchWindowsLogons = $true
            WatchRdp           = $true
            WatchSqlServer     = $true
            IncludePrivateIps  = $false
            SprayDetect        = $true
            SprayDistinctIps   = 5
            SprayWindowMinutes = 60
            SprayBanIps        = $true
            WatchFtp           = $false
            WatchIisBasicAuth  = $false
            IisLogFolder       = 'C:\inetpub\logs\LogFiles'
            WatchMySql         = $false
            MySqlErrorLog      = ''
            WatchWinRm         = $false
        }
        LoginAlert   = [ordered]@{
            '_help'           = 'Event 1016 when a user logs in from an IP that user did not use in the last LearnDays days. LogonTypes 10 = RDP. The first run only learns, it does not alert.'
            Enabled           = $true
            LogonTypes        = @(10)
            IncludePrivateIps = $false
            LearnDays         = 30
        }
        GeoBlock     = [ordered]@{
            '_help'           = 'Mode AllowList = block every country except Countries. Mode BlockList = block only Countries. Countries are 2-letter codes like SA, AE, IN. Ports empty = all ports, or list like [3389, 1433]. Source DbIpLite = free download, no account. MaxMind = needs MaxMindLicenseKey. File = your own CSV in File.'
            Enabled           = $false
            Mode              = 'AllowList'
            Countries         = @('SA')
            Ports             = @()
            IncludeIPv6       = $true
            Source            = 'DbIpLite'
            MaxMindLicenseKey = ''
            File              = ''
            UpdateDays        = 30
        }
        RansomwareGuard = [ordered]@{
            '_help'              = 'Folders empty = all shared folders. SQL Server backup folders are always watched (SqlBackupFolders plus the ones found in the registry). MassChange = MassChangeFiles files within MassChangeSeconds. SlowAttackWindows = slower attacks. FileTypeCheck = a file of a type in FileTypes that no longer looks like that type (encrypted) is bad; FileTypeBadLimit bad files within FileTypeBadHours hours trigger the guard. RansomSigns = known ransomware extensions and ransom note names. SqlServiceStopAction Alert or Block. WhitelistExempt=false means whitelisted IPs are still blocked by the guard. AlertOnly=true only logs (good for the first week).'
            Enabled              = $false
            Folders              = @()
            SqlBackupFolders     = @()
            SqlAutoDetectFolders = $true
            Canary               = $true
            CanaryNames          = @('000-SentinelDT-do-not-touch.docx', 'zzz-SentinelDT-do-not-touch.xlsx')
            SqlCanaryNames       = @('000-SentinelDT-do-not-touch.bak', 'zzz-SentinelDT-do-not-touch.trn')
            MassChange           = $true
            MassChangeFiles      = 100
            MassChangeSeconds    = 10
            SlowAttackWindows    = @([ordered]@{ Files = 300; Minutes = 5 }, [ordered]@{ Files = 1000; Minutes = 60 })
            FileTypeCheck        = $true
            FileTypes            = @('.bak', '.trn', '.mdf', '.ndf', '.ldf', '.docx', '.xlsx', '.pptx', '.doc', '.xls', '.ppt', '.pdf', '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tif', '.tiff', '.zip', '.7z', '.rar')
            FileTypeBadLimit     = 2
            FileTypeBadHours     = 24
            RansomSigns          = $true
            RansomExtensions     = @('.locked', '.lockbit', '.encrypted', '.crypted', '.cry', '.crypto', '.cryptolocker', '.wncry', '.wcry', '.wnry', '.locky', '.zepto', '.odin', '.cerber', '.cerber3', '.phobos', '.eking', '.eight', '.devos', '.dharma', '.arena', '.makop', '.mallox', '.djvu', '.ryk', '.ryuk', '.conti', '.hive', '.blackcat', '.alphv', '.royal', '.akira', '.medusa', '.basta', '.babuk', '.lockfile', '.clop', '.cl0p', '.avaddon', '.revil', '.sodinokibi', '.maze', '.egregor', '.ragnar', '.nefilim', '.netwalker', '.globeimposter', '.rhysida', '.8base', '.bianlian', '.trigona', '.cactus')
            RansomNoteNames      = @('*HOW_TO_DECRYPT*', '*HOW-TO-DECRYPT*', '*HOW_TO_RECOVER*', '*HOW-TO-RECOVER*', '*DECRYPT_INSTRUCTION*', '*DECRYPT-INSTRUCTION*', '*RESTORE_FILES*', '*RESTORE-MY-FILES*', '*RECOVER-FILES*', '*RECOVERY_INSTRUCTIONS*', '*_readme_*.txt', 'README_FOR_DECRYPT*', '*-DECRYPT.txt', '*-DECRYPT.html', '*.README.txt', '*FILES_ENCRYPTED*', '*YOUR_FILES*', 'info.hta', '*_HELP_INSTRUCTION*', '*READ_ME_TO_DECRYPT*', 'RyukReadMe*', 'restore-my-files.txt', 'readme-warning.txt')
            SqlServiceWatch      = $true
            SqlServiceStopAction = 'Alert'
            IgnoreExtensions     = @('.tmp', '.log', '.lock', '.ldb', '.laccdb', '.~tmp')
            AlertOnly            = $false
            BanIp                = $true
            DisableAccount       = $true
            CloseSmbSession      = $true
            IncludePrivateIps    = $true
            WhitelistExempt      = $false
            NeverDisableAccounts = @('Administrator')
        }
        CommandWatch = [ordered]@{
            '_help'        = 'Watches started programs (event 4688) for commands that delete shadow copies or backups. Action Block = block the IP and log off the user; Alert = event 1017 only. Programs run as SYSTEM are only alerted. Set Action to Alert if your admins delete shadow copies by hand.'
            Enabled        = $true
            Action         = 'Block'
            LogoffSession  = $true
            DisableAccount = $false
        }
        TrackWatch   = [ordered]@{
            '_help'       = 'Event 1018 when an event log is cleared, someone is added to an admin group or a new account is made, or Defender protection is turned off.'
            Enabled       = $true
            LogCleared    = $true
            NewAdmins     = $true
            DefenderOff   = $true
        }
        Defender     = [ordered]@{
            '_help'                = 'Check = report Defender problems (event 1008). ControlledFolderAccess and RansomwareAsrRules: Off (SentinelDT does not touch it), AuditMode (log only) or Enabled (block). Tamper protection cannot be turned on by a script.'
            Check                  = $true
            TurnOnRealTime         = $true
            ControlledFolderAccess = 'Off'
            ControlledFolders      = @()
            RansomwareAsrRules     = 'Off'
        }
        SelfProtect  = [ordered]@{
            '_help'            = 'Keeps a hidden copy in C:\ProgramData\SentinelDT and puts back the script, config.json and tasks if they are deleted or changed (event 1011). Heartbeat = event 1012 every HeartbeatMinutes.'
            Enabled            = $true
            Heartbeat          = $true
            HeartbeatMinutes   = 5
        }
    }
}

# ===================== helpers =====================

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$msg) {
    try {
        if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
            Move-Item -Force $LogFile ($LogFile + '.1')
        }
        $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch {}
}

function Write-Evt([int]$id, [string]$msg, [string]$type = 'Warning') {
    try { Write-EventLog -LogName Application -Source $EventSource -EventId $id -EntryType $type -Message $msg -ErrorAction Stop } catch {}
}

function Get-NowUtc { return [datetime]::UtcNow }
function To-Iso([datetime]$d) { return $d.ToUniversalTime().ToString('o') }
function From-Iso([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    try { return [datetime]::Parse($s, $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}
function Format-Local([string]$iso) {
    $d = From-Iso $iso
    if ($null -eq $d) { return '-' }
    return $d.ToLocalTime().ToString('yyyy-MM-dd HH:mm')
}

function To-Bool($v) {
    if ($v -is [bool]) { return $v }
    if ($null -eq $v) { return $false }
    return ([string]$v -match '^\s*(true|yes|on|1|enabled)\s*$')
}
function To-Int($v, [int]$default) {
    $n = 0
    if ($null -ne $v -and [int]::TryParse(([string]$v).Trim(), [ref]$n)) { return $n }
    return $default
}
function To-List($v) {
    $out = @()
    foreach ($x in @($v)) {
        if ($null -eq $x) { continue }
        $s = ([string]$x).Trim()
        if ($s -ne '') { $out += $s }
    }
    return $out
}

function Invoke-WithLock([scriptblock]$__body, [string]$__mutexName = $MainMutex, [int]$__waitMs = 60000) {
    $__mtx = New-Object System.Threading.Mutex($false, $__mutexName)
    $__got = $false
    try { $__got = $__mtx.WaitOne($__waitMs) } catch [System.Threading.AbandonedMutexException] { $__got = $true }
    if (-not $__got) { Write-Log ('SKIP        another SentinelDT job is busy ({0})' -f $__mutexName); $__mtx.Dispose(); return }
    try { & $__body } finally { $__mtx.ReleaseMutex(); $__mtx.Dispose() }
}

# ---------------- JSON / config ----------------

function ConvertTo-OrderedHash($obj) {
    if ($null -eq $obj) { return $null }
    if ($obj -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in @($obj.Keys)) { $h[[string]$k] = ConvertTo-OrderedHash $obj[$k] }
        return $h
    }
    if ($obj -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $obj.PSObject.Properties) { $h[$p.Name] = ConvertTo-OrderedHash $p.Value }
        return $h
    }
    if ($obj -is [System.Array]) {
        $list = @()
        foreach ($x in $obj) { $list += , (ConvertTo-OrderedHash $x) }
        return , $list
    }
    return $obj
}

function ConvertTo-PrettyJson($v, [int]$indent = 0) {
    $pad  = '  ' * $indent
    $pad2 = '  ' * ($indent + 1)
    if ($null -eq $v) { return 'null' }
    if ($v -is [bool]) { if ($v) { return 'true' } else { return 'false' } }
    if ($v -is [string]) { return (ConvertTo-Json -InputObject $v -Compress) }
    if ($v -is [System.Collections.IDictionary]) {
        if ($v.Count -eq 0) { return '{}' }
        $items = @()
        foreach ($k in @($v.Keys)) {
            $items += ($pad2 + (ConvertTo-Json -InputObject ([string]$k) -Compress) + ': ' + (ConvertTo-PrettyJson $v[$k] ($indent + 1)))
        }
        return ("{`r`n" + ($items -join ",`r`n") + "`r`n" + $pad + '}')
    }
    if ($v -is [System.Collections.IEnumerable]) {
        $arr = @($v)
        if ($arr.Count -eq 0) { return '[]' }
        $simple = $true
        foreach ($x in $arr) { if ($x -is [System.Collections.IDictionary] -or ($x -is [System.Collections.IEnumerable] -and -not ($x -is [string]))) { $simple = $false } }
        $parts = @()
        foreach ($x in $arr) { $parts += (ConvertTo-PrettyJson $x ($indent + 1)) }
        if ($simple) { return ('[' + ($parts -join ', ') + ']') }
        return ("[`r`n" + (($parts | ForEach-Object { $pad2 + $_ }) -join ",`r`n") + "`r`n" + $pad + ']')
    }
    if ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal] -or $v -is [single] -or $v -is [int16] -or $v -is [byte]) {
        return [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $v)
    }
    return (ConvertTo-Json -InputObject ([string]$v) -Compress)
}

function Read-JsonFile([string]$path) {
    if (-not (Test-Path $path)) { return [ordered]@{} }
    try {
        $raw = [IO.File]::ReadAllText($path)
        if ([string]::IsNullOrWhiteSpace($raw)) { return [ordered]@{} }
        $h = ConvertTo-OrderedHash (ConvertFrom-Json -InputObject $raw)
        if ($h -is [System.Collections.IDictionary]) { return $h }
    } catch {}
    return [ordered]@{}
}

function Write-JsonFile([string]$path, $data) {
    $tmp = $path + '.tmp'
    [IO.File]::WriteAllText($tmp, (ConvertTo-PrettyJson $data), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -Force $tmp $path
}

function Merge-Config($def, $cur) {
    $out = [ordered]@{}
    foreach ($k in @($def.Keys)) {
        $dv = $def[$k]
        if ($k.StartsWith('_')) { $out[$k] = $dv; continue }
        if ($cur -and $cur.Contains($k)) {
            $cv = $cur[$k]
            if ($dv -is [System.Collections.IDictionary]) {
                if ($cv -is [System.Collections.IDictionary]) { $out[$k] = Merge-Config $dv $cv } else { $out[$k] = $dv }
            } else {
                $out[$k] = $cv
            }
        } else {
            $out[$k] = $dv
        }
    }
    if ($cur) {
        foreach ($k in @($cur.Keys)) {
            if (-not $out.Contains($k) -and -not ([string]$k).StartsWith('_')) { $out[$k] = $cur[$k] }
        }
    }
    return $out
}

function Get-Config {
    $def = Get-DefaultConfig
    $cur = $null
    if (Test-Path $ConfigFile) {
        try {
            $raw = [IO.File]::ReadAllText($ConfigFile)
            $cur = ConvertTo-OrderedHash (ConvertFrom-Json -InputObject $raw -ErrorAction Stop)
            if (-not ($cur -is [System.Collections.IDictionary])) { throw 'config.json must be one { ... } object' }
            try {
                if (-not (Test-Path $LastGoodConfig) -or ((Get-Item $ConfigFile).LastWriteTimeUtc -gt (Get-Item $LastGoodConfig).LastWriteTimeUtc)) {
                    Copy-Item -Force $ConfigFile $LastGoodConfig
                }
            } catch {}
        } catch {
            $err = $_.Exception.Message
            Write-Log ("ERROR       config.json is not valid, using last good settings: {0}" -f $err)
            Write-Evt 1010 ("SentinelDT ERROR config.json is not valid JSON, last good settings used: {0}" -f $err) 'Warning'
            Write-Host ("config.json is not valid: {0}" -f $err) -ForegroundColor Red
            $cur = $null
            if (Test-Path $LastGoodConfig) {
                try { $cur = ConvertTo-OrderedHash (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($LastGoodConfig)) -ErrorAction Stop) } catch { $cur = $null }
            }
        }
    }
    return (Merge-Config $def $cur)
}

function Save-Config($cfg) {
    Write-JsonFile $ConfigFile $cfg
}

# ---------------- IP helpers ----------------

function Normalize-Ip([string]$ip) {
    if ([string]::IsNullOrWhiteSpace($ip)) { return $null }
    $ip = $ip.Trim().Trim('[', ']')
    if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed)) { return $null }
    if ($parsed.IsIPv4MappedToIPv6) { $parsed = $parsed.MapToIPv4() }
    return $parsed.ToString()
}

function Test-PrivateIp([string]$ip) {
    $a = [System.Net.IPAddress]::Parse($ip)
    if ([System.Net.IPAddress]::IsLoopback($a)) { return $true }
    $b = $a.GetAddressBytes()
    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        if ($b[0] -eq 10) { return $true }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $true }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $true }   # carrier-grade NAT
        if ($b[0] -eq 127 -or $b[0] -eq 0) { return $true }
        return $false
    }
    if ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal) { return $true }
    if (($b[0] -band 0xfe) -eq 0xfc) { return $true }   # fc00::/7
    return $false
}

function Get-SelfIps {
    $list = @()
    try { $list = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { Normalize-Ip $_.IPAddress } | Where-Object { $_ }) } catch {}
    return $list
}

function Resolve-ClientIp([string]$name) {
    if ([string]::IsNullOrWhiteSpace($name)) { return $null }
    $n = Normalize-Ip $name
    if ($n) { return $n }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($name.Trim())
        $v4 = @($addrs | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
        if ($v4.Count) { return $v4[0].ToString() }
        if ($addrs.Count) { return (Normalize-Ip $addrs[0].ToString()) }
    } catch {}
    return $null
}

# ---------------- IP range math (IPv4 and IPv6, BigInteger) ----------------

function New-Range([bool]$v6, $s, $e) { return [pscustomobject]@{ V6 = $v6; S = $s; E = $e } }

function ConvertTo-Big([System.Net.IPAddress]$a) {
    $b = $a.GetAddressBytes()
    [array]::Reverse($b)
    $p = New-Object byte[] ($b.Length + 1)
    [array]::Copy($b, $p, $b.Length)
    return [System.Numerics.BigInteger]::new([byte[]]$p)
}

function ConvertFrom-Big($n, [int]$len) {
    $raw = $n.ToByteArray()
    $b = New-Object byte[] $len
    [array]::Copy($raw, $b, [math]::Min($raw.Length, $len))
    [array]::Reverse($b)
    return ([System.Net.IPAddress]::new([byte[]]$b)).ToString()
}

function Get-IpRange([string]$text) {
    # accepts 1.2.3.4   1.2.3.0/24   1.2.3.4-1.2.3.9   (and the IPv6 forms)
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    $t = $text.Trim()
    $a = $null
    if ($t.Contains('/')) {
        $parts = $t.Split('/')
        if ($parts.Count -ne 2) { return $null }
        $ipn = Normalize-Ip $parts[0]
        if (-not $ipn) { return $null }
        $a = [System.Net.IPAddress]::Parse($ipn)
        $bits = 32
        if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $bits = 128 }
        $p = 0
        if (-not [int]::TryParse($parts[1].Trim(), [ref]$p) -or $p -lt 0 -or $p -gt $bits) { return $null }
        $size = $BI::Pow(2, $bits - $p)
        $n = ConvertTo-Big $a
        $s = $BI::Multiply($BI::Divide($n, $size), $size)
        $e = $BI::Subtract($BI::Add($s, $size), $BI::One)
        return (New-Range ($bits -eq 128) $s $e)
    }
    if ($t.Contains('-')) {
        $parts = $t.Split('-')
        if ($parts.Count -ne 2) { return $null }
        return (Get-RangeFromPair $parts[0] $parts[1])
    }
    $ipn = Normalize-Ip $t
    if (-not $ipn) { return $null }
    $a = [System.Net.IPAddress]::Parse($ipn)
    $v = ConvertTo-Big $a
    return (New-Range ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) $v $v)
}

function Get-RangeFromPair([string]$from, [string]$to) {
    $from = $from.Trim().Trim('"'); $to = $to.Trim().Trim('"')
    if ($from -match '^\d+$' -and $to -match '^\d+$') {
        # integer form (IP2Location LITE)
        $s = $BI::Parse($from); $e = $BI::Parse($to)
        if ($s.CompareTo($e) -gt 0) { return $null }
        return (New-Range ($e.CompareTo($MaxV4) -gt 0) $s $e)
    }
    $a = Normalize-Ip $from; $b = Normalize-Ip $to
    if (-not $a -or -not $b) { return $null }
    $ia = [System.Net.IPAddress]::Parse($a); $ib = [System.Net.IPAddress]::Parse($b)
    if ($ia.AddressFamily -ne $ib.AddressFamily) { return $null }
    $s = ConvertTo-Big $ia; $e = ConvertTo-Big $ib
    if ($s.CompareTo($e) -gt 0) { $tmp = $s; $s = $e; $e = $tmp }
    return (New-Range ($ia.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) $s $e)
}

function Merge-Ranges($ranges) {
    $sorted = @(@($ranges) | Where-Object { $null -ne $_ } | Sort-Object -Property S)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $sorted) {
        if ($out.Count -gt 0) {
            $last = $out[$out.Count - 1]
            if ($r.S.CompareTo($BI::Add($last.E, $BI::One)) -le 0) {
                if ($r.E.CompareTo($last.E) -gt 0) { $last.E = $r.E }
                continue
            }
        }
        $out.Add((New-Range $r.V6 $r.S $r.E))
    }
    return , $out.ToArray()
}

function Invert-Ranges($merged, [bool]$v6) {
    $max = $MaxV4
    if ($v6) { $max = $MaxV6 }
    $out = New-Object System.Collections.Generic.List[object]
    $next = $BI::Zero
    foreach ($r in @($merged)) {
        if ($null -eq $r) { continue }
        if ($r.S.CompareTo($next) -gt 0) { $out.Add((New-Range $v6 $next ($BI::Subtract($r.S, $BI::One)))) }
        $n2 = $BI::Add($r.E, $BI::One)
        if ($n2.CompareTo($next) -gt 0) { $next = $n2 }
    }
    if ($next.CompareTo($max) -le 0) { $out.Add((New-Range $v6 $next $max)) }
    return , $out.ToArray()
}

function Remove-Ranges($a, $b) {
    # a minus b (both merged and sorted)
    $b = @(@($b) | Where-Object { $null -ne $_ })
    $out = New-Object System.Collections.Generic.List[object]
    $j = 0
    $bc = $b.Count
    foreach ($r in @($a)) {
        if ($null -eq $r) { continue }
        $s = $r.S; $e = $r.E
        while ($j -lt $bc -and $b[$j].E.CompareTo($s) -lt 0) { $j++ }
        $k = $j
        $alive = $true
        while ($k -lt $bc -and $b[$k].S.CompareTo($e) -le 0) {
            if ($b[$k].S.CompareTo($s) -gt 0) { $out.Add((New-Range $r.V6 $s ($BI::Subtract($b[$k].S, $BI::One)))) }
            $ns = $BI::Add($b[$k].E, $BI::One)
            if ($ns.CompareTo($s) -gt 0) { $s = $ns }
            if ($s.CompareTo($e) -gt 0) { $alive = $false; break }
            $k++
        }
        if ($alive -and $s.CompareTo($e) -le 0) { $out.Add((New-Range $r.V6 $s $e)) }
    }
    return , $out.ToArray()
}

function Test-InRanges([string]$ip, $ranges) {
    $r = Get-IpRange $ip
    if (-not $r) { return $false }
    foreach ($x in @($ranges)) {
        if ($null -eq $x -or $x.V6 -ne $r.V6) { continue }
        if ($x.S.CompareTo($r.S) -le 0 -and $x.E.CompareTo($r.E) -ge 0) { return $true }
    }
    return $false
}

function Format-Range($r) {
    $len = 4
    if ($r.V6) { $len = 16 }
    $s = ConvertFrom-Big $r.S $len
    if ($r.S.CompareTo($r.E) -eq 0) { return $s }
    return ('{0}-{1}' -f $s, (ConvertFrom-Big $r.E $len))
}

function Format-WhitelistEntry([string]$text) {
    $t = $text.Trim()
    if ($t.Contains('/')) {
        $p = $t.Split('/')
        $ip = Normalize-Ip $p[0]
        if ($ip) { return ('{0}/{1}' -f $ip, $p[1].Trim()) }
        return $null
    }
    if ($t.Contains('-')) {
        $p = $t.Split('-')
        $a = Normalize-Ip $p[0]; $b = Normalize-Ip $p[1]
        if ($a -and $b) { return ('{0}-{1}' -f $a, $b) }
        return $null
    }
    return (Normalize-Ip $t)
}

function Get-WhitelistRanges($cfg) {
    return @(To-List $cfg.Whitelist | ForEach-Object { Get-IpRange $_ } | Where-Object { $null -ne $_ })
}

# ---------------- ban state (same format as v1) ----------------

function New-Entry([string]$ip) {
    return [pscustomobject]@{
        Ip = $ip; BanCount = 0; BannedUntil = ''; Permanent = $false
        LastBan = ''; LastUnban = ''; LastUser = ''; Source = ''
    }
}

function Load-State {
    $h = @{}
    if (Test-Path $StateFile) {
        $raw = Get-Content $StateFile -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $parsed = ConvertFrom-Json -InputObject $raw
            foreach ($e in $parsed) {
                if ($e -and $e.Ip) {
                    $e.BanCount  = [int]$e.BanCount
                    $e.Permanent = [bool]$e.Permanent
                    $h[$e.Ip] = $e
                }
            }
        }
    }
    return $h
}

function Save-State($h) {
    $list = @($h.Values | Sort-Object Ip)
    $json = ConvertTo-Json -InputObject $list -Depth 3
    if (-not $json) { $json = '[]' }
    $tmp = $StateFile + '.tmp'
    Set-Content -Path $tmp -Value $json -Encoding UTF8
    Move-Item -Force $tmp $StateFile
}

function Test-Banned($e, [datetime]$nowUtc) {
    if ($e.Permanent) { return $true }
    $u = From-Iso $e.BannedUntil
    return ($null -ne $u -and $u -gt $nowUtc)
}

function Sync-Firewall($h) {
    $now = Get-NowUtc
    $ips = @($h.Values | Where-Object { Test-Banned $_ $now } | ForEach-Object { $_.Ip } | Sort-Object)
    $existing = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
    $chunks = [math]::Ceiling($ips.Count / $IpsPerRule)
    for ($i = 0; $i -lt $chunks; $i++) {
        $chunk = $ips[($i * $IpsPerRule)..([math]::Min(($i + 1) * $IpsPerRule, $ips.Count) - 1)]
        $name = "SentinelDT-$($i + 1)"
        if ($existing | Where-Object { $_.Name -eq $name }) {
            Set-NetFirewallRule -Name $name -RemoteAddress $chunk -ErrorAction Stop
        } else {
            New-NetFirewallRule -Name $name -DisplayName $name -Group $RuleGroup `
                -Description 'Managed by C:\SentinelDT\sentineldt.ps1 - do not edit by hand' `
                -Direction Inbound -Action Block -Protocol Any -Profile Any `
                -RemoteAddress $chunk -ErrorAction Stop | Out-Null
        }
    }
    foreach ($r in $existing) {
        $n = 0
        if ($r.Name -match '^SentinelDT-(\d+)$') { $n = [int]$Matches[1] }
        if ($n -gt $chunks -or $n -eq 0) { Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
    }
}

function Get-RwRuleName([string]$ip) { return ('SentinelDT-RW-' + ($ip -replace '[:\.]', '_')) }

function Do-Unban($h, [string]$ip, [string]$reason) {
    $e = $h[$ip]
    if (-not $e) { return $false }
    $e.Permanent = $false
    $e.BannedUntil = ''
    $e.BanCount = 0
    $e.LastUnban = To-Iso (Get-NowUtc)
    Remove-NetFirewallRule -Name (Get-RwRuleName $ip) -ErrorAction SilentlyContinue
    Write-Log ("UNBAN       {0,-40} reason={1}" -f $ip, $reason)
    Write-Evt 1003 ("SentinelDT UNBAN {0} reason={1}" -f $ip, $reason) 'Information'
    return $true
}

# ===================== 1. LOGIN BANS =====================

# ---------------- extra login sources (FTP, IIS, MySQL logs) ----------------

function Read-NewLines([string]$path, [long]$offset) {
    $res = @{ Lines = @(); Offset = $offset }
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $len = $fs.Length
        if ($offset -gt $len -or $offset -lt 0) { $offset = 0 }   # file was rotated or cut
        $res.Offset = $offset
        $want = [int][math]::Min([long]4194304, $len - $offset)
        if ($want -le 0) { return $res }
        [void]$fs.Seek($offset, [IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] $want
        $got = 0
        while ($got -lt $want) {
            $n = $fs.Read($buf, $got, $want - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -gt 0) {
            $last = [Array]::LastIndexOf($buf, [byte]10, $got - 1)
            if ($last -ge 0) {
                $text = [Text.Encoding]::UTF8.GetString($buf, 0, $last + 1)
                $res.Lines = @($text -split "`r?`n" | Where-Object { $_ })
                $res.Offset = $offset + $last + 1
            }
        }
    } catch {
    } finally { if ($fs) { $fs.Dispose() } }
    return $res
}

function Get-RecentLogFiles([string]$folder, [string]$pattern) {
    $out = @()
    if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { return $out }
    $cut = (Get-Date).AddDays(-2)
    foreach ($d in @(Get-ChildItem -LiteralPath $folder -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $pattern })) {
        $out += @(Get-ChildItem -LiteralPath $d.FullName -File -Filter '*.log' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt $cut } | Sort-Object LastWriteTime -Descending | Select-Object -First 2 | ForEach-Object { $_.FullName })
    }
    return $out
}

function Get-W3CFields([string]$path) {
    $r = Read-NewLines $path 0
    $fields = $null
    foreach ($l in @($r.Lines | Select-Object -First 200)) {
        if ($l.StartsWith('#Fields:')) { $fields = @($l.Substring(8).Trim() -split ' ') }
    }
    return $fields
}

function ConvertFrom-W3CLine([string]$line, $fields, [string]$kind) {
    $v = $line.Split(' ')
    if ($v.Count -lt @($fields).Count) { return $null }
    $m = @{}
    for ($i = 0; $i -lt @($fields).Count; $i++) { $m[$fields[$i]] = $v[$i] }
    $fail = $false
    if ($kind -eq 'FTP') { $fail = ($m['cs-method'] -eq 'PASS' -and $m['sc-status'] -eq '530') }
    else { $fail = ($m['sc-status'] -eq '401' -and $m['sc-substatus'] -eq '1') }
    if (-not $fail) { return $null }
    $ip = Normalize-Ip ([string]$m['c-ip'])
    if (-not $ip) { return $null }
    $user = [string]$m['cs-username']
    if ($user -eq '-') { $user = '' }
    return [pscustomobject]@{ Ip = $ip; User = $user }
}

function ConvertFrom-MySqlLine([string]$line) {
    if ($line -match "Access denied for user '([^']*)'@'([^']+)'") {
        $ip = Normalize-Ip $Matches[2]
        if ($ip) { return [pscustomobject]@{ Ip = $ip; User = $Matches[1] } }
    }
    return $null
}

function Get-LogSourceFailures($lb, [datetime]$sinceUtc) {
    $jobs = New-Object System.Collections.Generic.List[object]
    $iis = [string]$lb.IisLogFolder
    if (To-Bool $lb.WatchFtp) { foreach ($f in @(Get-RecentLogFiles $iis 'FTPSVC*')) { $jobs.Add(@($f, 'FTP')) } }
    if (To-Bool $lb.WatchIisBasicAuth) { foreach ($f in @(Get-RecentLogFiles $iis 'W3SVC*')) { $jobs.Add(@($f, 'IIS')) } }
    $my = [string]$lb.MySqlErrorLog
    if ((To-Bool $lb.WatchMySql) -and $my -and (Test-Path -LiteralPath $my)) { $jobs.Add(@($my, 'MySQL')) }

    $st = Read-JsonFile $SourcesStatusFile
    $off = @{}
    if ($st.Offsets -is [System.Collections.IDictionary]) { foreach ($k in @($st.Offsets.Keys)) { $off[$k] = $st.Offsets[$k] } }
    $recent = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($st.Recent)) { if ($r -is [System.Collections.IDictionary] -and $r.Ip) { $recent.Add($r) } }
    $now = Get-NowUtc
    $newOff = [ordered]@{}
    foreach ($j in $jobs) {
        $path = $j[0]; $kind = $j[1]
        if (-not $off.ContainsKey($path)) {
            # first time we see this file: start at its end, old lines are history
            try { $newOff[$path] = [long](Get-Item -LiteralPath $path).Length } catch {}
            continue
        }
        $r = Read-NewLines $path ([long]$off[$path])
        $newOff[$path] = $r.Offset
        $fields = $null
        if ($kind -ne 'MySQL') { $fields = Get-W3CFields $path }
        foreach ($line in $r.Lines) {
            if ($line.StartsWith('#')) {
                if ($line.StartsWith('#Fields:')) { $fields = @($line.Substring(8).Trim() -split ' ') }
                continue
            }
            $x = $null
            if ($kind -eq 'MySQL') { $x = ConvertFrom-MySqlLine $line }
            elseif ($fields) { $x = ConvertFrom-W3CLine $line $fields $kind }
            if ($x) { $recent.Add([ordered]@{ Ip = $x.Ip; User = $x.User; Source = $kind; Time = (To-Iso $now) }) }
        }
    }
    $cut = $now.AddMinutes(-180)
    $keep = @($recent | Where-Object { $t = From-Iso ([string]$_.Time); $null -ne $t -and $t -gt $cut })
    if ($keep.Count -gt 5000) { $keep = @($keep | Select-Object -Last 5000) }
    if ($jobs.Count -or $keep.Count -ne $recent.Count) {
        try { Write-JsonFile $SourcesStatusFile ([ordered]@{ Offsets = $newOff; Recent = $keep }) } catch {}
    }
    $out = @()
    foreach ($r in $keep) {
        $t = From-Iso ([string]$r.Time)
        if ($t -ge $sinceUtc) { $out += [pscustomobject]@{ Ip = [string]$r.Ip; User = [string]$r.User; Source = [string]$r.Source; Time = $t } }
    }
    return $out
}

function Get-Failures([datetime]$sinceUtc, $lb) {
    $out = New-Object System.Collections.Generic.List[object]
    $start = $sinceUtc.ToLocalTime()
    $winTimes = @{}

    # Windows logins (RDP / SMB / WinRM)
    if ((To-Bool $lb.WatchWindowsLogons) -or (To-Bool $lb.WatchWinRm)) {
        try {
            $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $start } -MaxEvents $MaxEvents -ErrorAction Stop
            foreach ($e in $ev) {
                $ip = Normalize-Ip ([string]$e.Properties[19].Value)
                $src = 'Windows/RDP'
                if (-not $ip -and (To-Bool $lb.WatchWinRm) -and ([string]$e.Properties[10].Value) -eq '3') {
                    # best effort: network logon with no IP in the event, use the client computer name
                    $ws = [string]$e.Properties[13].Value
                    if ($ws -and $ws -ne '-' -and $ws -ine $env:COMPUTERNAME) { $ip = Resolve-ClientIp $ws; $src = 'WinRM/network' }
                }
                if (-not $ip) { continue }
                if ($src -eq 'Windows/RDP' -and -not (To-Bool $lb.WatchWindowsLogons)) { continue }
                $t = $e.TimeCreated.ToUniversalTime()
                $out.Add([pscustomobject]@{ Ip = $ip; User = [string]$e.Properties[5].Value; Source = $src; Time = $t })
                if (-not $winTimes.ContainsKey($ip)) { $winTimes[$ip] = New-Object System.Collections.Generic.List[datetime] }
                $winTimes[$ip].Add($t)
            }
        } catch {}
    }

    # RDP with NLA: 4625 often has no IP, event 140 has it
    if (To-Bool $lb.WatchRdp) {
        try {
            $ev = Get-WinEvent -FilterHashtable @{ LogName = $RdpChannel; Id = 140; StartTime = $start } -MaxEvents $MaxEvents -ErrorAction Stop
            foreach ($e in $ev) {
                $ip = $null
                if ($e.Properties.Count -gt 0) { $ip = Normalize-Ip ([string]$e.Properties[0].Value) }
                if (-not $ip -and ([string]$e.Message) -match '(\d{1,3}(?:\.\d{1,3}){3})') { $ip = Normalize-Ip $Matches[1] }
                if (-not $ip) { continue }
                $t = $e.TimeCreated.ToUniversalTime()
                $dup = $false   # same attempt already counted from 4625
                if ($winTimes.ContainsKey($ip)) {
                    foreach ($wt in $winTimes[$ip]) { if ([math]::Abs(($wt - $t).TotalSeconds) -le 5) { $dup = $true; break } }
                }
                if ($dup) { continue }
                $out.Add([pscustomobject]@{ Ip = $ip; User = '(rdp)'; Source = 'RDP'; Time = $t })
            }
        } catch {}
    }

    # SQL Server logins
    if (To-Bool $lb.WatchSqlServer) {
        try {
            $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 18456; StartTime = $start } -MaxEvents $MaxEvents -ErrorAction Stop
            foreach ($e in $ev) {
                $text = ($e.Properties | ForEach-Object { [string]$_.Value }) -join ' '
                if ($text -match 'CLIENT:\s*([0-9a-fA-F\.:]+)\]') {
                    $ip = Normalize-Ip $Matches[1]
                    if ($ip) {
                        $out.Add([pscustomobject]@{ Ip = $ip; User = [string]$e.Properties[0].Value; Source = 'SQL'; Time = $e.TimeCreated.ToUniversalTime() })
                    }
                }
            }
        } catch {}
    }

    # FTP, IIS and MySQL log files
    try { foreach ($x in @(Get-LogSourceFailures $lb $sinceUtc)) { $out.Add($x) } } catch { Write-Log ("ERROR       log file sources: {0}" -f $_.Exception.Message) }

    return $out
}

function Test-BanCandidate([string]$ip, $wl, $self, [bool]$privateOk) {
    if (Test-InRanges $ip $wl) { return $false }
    if ($self -contains $ip) { return $false }
    if ([System.Net.IPAddress]::IsLoopback([System.Net.IPAddress]::Parse($ip))) { return $false }
    if ((Test-PrivateIp $ip) -and -not $privateOk) { return $false }
    return $true
}

function Add-LoginBan($h, [string]$ip, [int]$fails, $last, [datetime]$now, [int]$banHours, [int]$permAfter, [string]$why) {
    $e = $h[$ip]
    if (-not $e) { $e = New-Entry $ip; $h[$ip] = $e }
    $e.BanCount = [int]$e.BanCount + 1
    $e.LastBan  = To-Iso $now
    $e.LastUser = $last.User
    $e.Source   = $last.Source
    $extra = ''
    if ($why) { $extra = ' reason=' + $why }
    if ($e.BanCount -ge $permAfter) {
        $e.Permanent = $true
        $e.BannedUntil = ''
        Write-Log ("BAN-PERM    {0,-40} fails={1} user={2} src={3} ban#{4}{5}" -f $ip, $fails, $last.User, $last.Source, $e.BanCount, $extra)
        Write-Evt 1002 ("SentinelDT PERMANENT BAN {0} fails={1} user={2} source={3} ban#{4}{5}" -f $ip, $fails, $last.User, $last.Source, $e.BanCount, $extra) 'Error'
    } else {
        $e.BannedUntil = To-Iso ($now.AddHours($banHours))
        Write-Log ("BAN-{0}H     {1,-40} fails={2} user={3} src={4} ban#{5}{6}" -f $banHours, $ip, $fails, $last.User, $last.Source, $e.BanCount, $extra)
        Write-Evt 1001 ("SentinelDT {0}H BAN {1} fails={2} user={3} source={4} ban#{5}{6}" -f $banHours, $ip, $fails, $last.User, $last.Source, $e.BanCount, $extra) 'Warning'
    }
}

function Invoke-LoginBan($cfg) {
    $lb        = $cfg.LoginBan
    $threshold = [math]::Max(1, (To-Int $lb.Threshold 3))
    $window    = [math]::Max(1, (To-Int $lb.WindowMinutes 10))
    $banHours  = [math]::Max(1, (To-Int $lb.BanHours 24))
    $permAfter = [math]::Max(1, (To-Int $lb.PermanentAfterBans 3))
    $privateOk = To-Bool $lb.IncludePrivateIps
    $sprayOn   = To-Bool $lb.SprayDetect
    $sprayIps  = [math]::Max(2, (To-Int $lb.SprayDistinctIps 5))
    $sprayWin  = [math]::Max(1, (To-Int $lb.SprayWindowMinutes 60))
    $exempt    = To-Bool $cfg.RansomwareGuard.WhitelistExempt

    $now     = Get-NowUtc
    $h       = Load-State
    $wl      = Get-WhitelistRanges $cfg
    $self    = Get-SelfIps
    $changed = $false

    # 1. expire finished temporary bans; release anything that got whitelisted
    foreach ($e in @($h.Values)) {
        if (-not $e.Permanent -and $e.BannedUntil) {
            $u = From-Iso $e.BannedUntil
            if ($null -ne $u -and $u -le $now) {
                $e.BannedUntil = ''
                $e.LastUnban = To-Iso $now
                Write-Log ("EXPIRED     {0,-40} (temporary ban ended, bans so far={1})" -f $e.Ip, $e.BanCount)
                Write-Evt 1003 ("SentinelDT UNBAN {0} reason=ban-expired bans={1}" -f $e.Ip, $e.BanCount) 'Information'
                $changed = $true
            }
        }
        if ((Test-InRanges $e.Ip $wl) -and (Test-Banned $e $now)) {
            # blocks made by the ransomware guard stay, unless RansomwareGuard.WhitelistExempt = true
            if ($exempt -or ($GuardSources -notcontains [string]$e.Source)) {
                if (Do-Unban $h $e.Ip 'whitelisted') { $changed = $true }
            }
        }
    }

    if (To-Bool $lb.Enabled) {
        $span = $window
        if ($sprayOn -and $sprayWin -gt $span) { $span = $sprayWin }
        $all = @(Get-Failures ($now.AddMinutes(-$span)) $lb)

        # 2. count recent failures per IP
        $winCut = $now.AddMinutes(-$window)
        foreach ($g in ($all | Where-Object { $_.Time -gt $winCut } | Group-Object Ip)) {
            $ip = $g.Name
            if (-not (Test-BanCandidate $ip $wl $self $privateOk)) { continue }
            $e = $h[$ip]
            if ($e -and (Test-Banned $e $now)) { continue }
            $since = $null
            if ($e) { $since = From-Iso $e.LastUnban }
            $recent = @($g.Group | Where-Object { $null -eq $since -or $_.Time -gt $since } | Sort-Object Time)
            if ($recent.Count -lt $threshold) { continue }
            Add-LoginBan $h $ip $recent.Count $recent[-1] $now $banHours $permAfter ''
            $changed = $true
        }

        # 3. password spray: one user name failing from many different IPs
        if ($sprayOn) {
            $sprayCut = $now.AddMinutes(-$sprayWin)
            $sst = Read-JsonFile $SprayStatusFile
            $alerted = [ordered]@{}
            if ($sst.Users -is [System.Collections.IDictionary]) {
                foreach ($k in @($sst.Users.Keys)) { $t = From-Iso ([string]$sst.Users[$k]); if ($null -ne $t -and $t -gt $sprayCut) { $alerted[$k] = $sst.Users[$k] } }
            }
            $named = @($all | Where-Object { $_.Time -gt $sprayCut -and $_.User -and ([string]$_.User) -notmatch '^(-|\(rdp\))$' })
            foreach ($g in ($named | Group-Object -Property { ([string]$_.User).ToLowerInvariant() })) {
                $recs = @($g.Group | Where-Object {
                    $r = $_
                    $en = $h[$r.Ip]
                    $lu = $null
                    if ($en) { $lu = From-Iso ([string]$en.LastUnban) }
                    ($null -eq $lu -or $r.Time -gt $lu) -and (Test-BanCandidate $r.Ip $wl $self $privateOk)
                })
                $ips = @($recs | ForEach-Object { $_.Ip } | Sort-Object -Unique)
                if ($ips.Count -lt $sprayIps) { continue }
                $new = @($ips | Where-Object { -not ($h[$_] -and (Test-Banned $h[$_] $now)) })
                if (-not $alerted.Contains($g.Name)) {
                    $msg = 'SentinelDT PASSWORD SPRAY: user name "{0}" failed from {1} different IPs in {2} minutes ({3}).' -f $g.Name, $ips.Count, $sprayWin, (($ips | Select-Object -First 20) -join ', ')
                    if (To-Bool $lb.SprayBanIps) { $msg += (' Banning {0} new IP(s).' -f $new.Count) } else { $msg += ' SprayBanIps = false, nothing banned.' }
                    Write-Log ('SPRAY       ' + $msg)
                    Write-Evt 1015 $msg 'Error'
                    $alerted[$g.Name] = To-Iso $now
                }
                if (To-Bool $lb.SprayBanIps) {
                    foreach ($ip in $new) {
                        $mine = @($recs | Where-Object { $_.Ip -eq $ip } | Sort-Object Time)
                        Add-LoginBan $h $ip $mine.Count $mine[-1] $now $banHours $permAfter 'password-spray'
                        $changed = $true
                    }
                }
            }
            if ($alerted.Count -or $sst.Count) { try { Write-JsonFile $SprayStatusFile ([ordered]@{ Users = $alerted }) } catch {} }
        }
    }

    # 4. apply to firewall
    $active = @($h.Values | Where-Object { Test-Banned $_ $now }).Count
    $ruleMissing = ($active -gt 0) -and -not (Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
    if ($changed -or $ruleMissing) {
        try { Sync-Firewall $h } catch { Write-Log ("ERROR       firewall sync: {0}" -f $_.Exception.Message) }
    }
    if ($changed) { Save-State $h }
}

# ---------------- login alerts (new IP) ----------------

function Get-LogonTypeXPath($types) {
    $p = @()
    foreach ($t in @($types)) { $p += ("Data[@Name='LogonType']={0}" -f [int]$t) }
    return ($p -join ' or ')
}

function Invoke-LoginAlert($cfg) {
    $la = $cfg.LoginAlert
    if (-not (To-Bool $la.Enabled)) { return }
    $types = @(To-List $la.LogonTypes | ForEach-Object { To-Int $_ 10 })
    if ($types.Count -eq 0) { $types = @(10) }
    $learn = [math]::Max(1, (To-Int $la.LearnDays 30))
    $privOk = To-Bool $la.IncludePrivateIps
    $st = Read-JsonFile $KnownLoginsFile
    $known = [ordered]@{}
    if ($st.Known -is [System.Collections.IDictionary]) { foreach ($k in @($st.Known.Keys)) { $known[$k] = $st.Known[$k] } }
    $now = Get-NowUtc
    $seeded = To-Bool $st.Seeded
    $since = From-Iso ([string]$st.Since)
    $ms = [int64]$learn * 86400000
    if ($seeded -and $null -ne $since) { $ms = [int64][math]::Min($ms, ($now - $since).TotalMilliseconds + 120000) }
    $xp = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[$(Get-LogonTypeXPath $types)]]"
    $ev = @()
    try { $ev = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 20000 -ErrorAction Stop) } catch {}
    $wl = Get-WhitelistRanges $cfg
    $alerts = 0
    foreach ($e in ($ev | Sort-Object TimeCreated)) {
        $ip = Normalize-Ip ([string]$e.Properties[18].Value)
        if (-not $ip) { continue }
        if ([System.Net.IPAddress]::IsLoopback([System.Net.IPAddress]::Parse($ip))) { continue }
        if ((Test-PrivateIp $ip) -and -not $privOk) { continue }
        $user = '{0}\{1}' -f $e.Properties[6].Value, $e.Properties[5].Value
        $key = ($user + '|' + $ip).ToLowerInvariant()
        $t = To-Iso ($e.TimeCreated.ToUniversalTime())
        if ($seeded -and -not $known.Contains($key) -and -not (Test-InRanges $ip $wl)) {
            $alerts++
            if ($alerts -le 20) {
                $msg = 'SentinelDT LOGIN FROM NEW IP: user={0} ip={1} logon type={2} time={3}. This user did not log in from this IP in the last {4} days. If this was not you, change the password and check the server.' -f $user, $ip, $e.Properties[8].Value, $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $learn
                Write-Log ('NEW-LOGIN   ' + $msg)
                Write-Evt 1016 $msg 'Warning'
            }
        }
        $known[$key] = $t
    }
    if ($alerts -gt 20) { Write-Log ("NEW-LOGIN   {0} more new-IP logins not reported separately" -f ($alerts - 20)) }
    $cut = $now.AddDays(-$learn)
    $keep = [ordered]@{}
    foreach ($k in @($known.Keys)) { $t = From-Iso ([string]$known[$k]); if ($null -ne $t -and $t -gt $cut) { $keep[$k] = $known[$k] } }
    if ($keep.Count -gt 5000) {
        $top = [ordered]@{}
        foreach ($k in @($keep.Keys | Sort-Object { [string]$keep[$_] } -Descending | Select-Object -First 5000)) { $top[$k] = $keep[$k] }
        $keep = $top
    }
    if (-not $seeded) { Write-Log ("NEW-LOGIN   learned {0} user/IP pair(s) from the last {1} days; alerts start now" -f $keep.Count, $learn) }
    try { Write-JsonFile $KnownLoginsFile ([ordered]@{ Seeded = $true; Since = (To-Iso $now); Known = $keep }) } catch {}
}

# ===================== 2. GEO-BLOCK =====================

function Get-GeoMode($g) { if ([string]$g.Mode -match 'block') { return 'BlockList' } else { return 'AllowList' } }

function Get-GeoSignature($cfg) {
    $g = $cfg.GeoBlock
    $parts = @(
        (Get-GeoMode $g),
        ((To-List $g.Countries | ForEach-Object { $_.ToUpper() } | Sort-Object) -join ','),
        ((To-List $g.Ports) -join ','),
        [string](To-Bool $g.IncludeIPv6),
        [string]$g.Source,
        [string]$g.File,
        ((To-List $cfg.Whitelist | Sort-Object) -join ',')
    )
    return ($parts -join '|')
}

function Save-Download([string]$url, [string]$outFile) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $tmp = $outFile + '.part'
    Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
    Move-Item -Force $tmp $outFile
}

function Test-GeoDbOld($cfg, $gs) {
    $g = $cfg.GeoBlock
    if ([string]$g.Source -match '^(?i)file') {
        $f = [string]$g.File
        if (-not $f -or -not (Test-Path $f)) { return $false }
        return ((Get-Item $f).LastWriteTimeUtc.ToString('o') -ne [string]$gs.DbStamp)
    }
    $d = From-Iso ([string]$gs.DbDate)
    if ($null -eq $d) { return $true }
    return (((Get-NowUtc) - $d).TotalDays -ge [math]::Max(1, (To-Int $g.UpdateDays 30)))
}

function Find-MaxMindFiles([string]$folder) {
    $loc = Get-ChildItem -Path $folder -Recurse -Filter 'GeoLite2-Country-Locations-en.csv' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $loc) { $loc = Get-ChildItem -Path $folder -Recurse -Filter '*-Country-Locations-en.csv' -ErrorAction SilentlyContinue | Select-Object -First 1 }
    $blocks = @(Get-ChildItem -Path $folder -Recurse -Filter '*-Country-Blocks-IPv*.csv' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    if (-not $loc -or $blocks.Count -eq 0) { return $null }
    return [pscustomobject]@{ Kind = 'MaxMind'; Locations = $loc.FullName; Blocks = $blocks; File = ''; Stamp = (Get-Item $loc.FullName).LastWriteTimeUtc.ToString('o') }
}

function Get-GeoDb($cfg, $gs, [bool]$refresh) {
    $g = $cfg.GeoBlock
    $src = [string]$g.Source
    New-Item -ItemType Directory -Force -Path $GeoDir | Out-Null

    if ($src -match '^(?i)file') {
        $f = [string]$g.File
        if (-not $f -or -not (Test-Path $f)) { throw "GeoBlock.File not found: '$f'" }
        if ((Get-Item $f).PSIsContainer) {
            $mm = Find-MaxMindFiles $f
            if (-not $mm) { throw "No GeoLite2 Country CSV files found in $f" }
            return $mm
        }
        $first = Get-Content -Path $f -TotalCount 1
        if ($first -match '^network,') {
            $mm = Find-MaxMindFiles (Split-Path -Parent $f)
            if (-not $mm) { throw "GeoLite2 Locations file must be in the same folder as $f" }
            return $mm
        }
        return [pscustomobject]@{ Kind = 'Range'; File = $f; Locations = ''; Blocks = @(); Stamp = (Get-Item $f).LastWriteTimeUtc.ToString('o') }
    }

    if ($src -match '^(?i)maxmind') {
        $key = [string]$g.MaxMindLicenseKey
        $mmDir = Join-Path $GeoDir 'maxmind'
        $have = $null
        if (Test-Path $mmDir) { $have = Find-MaxMindFiles $mmDir }
        if (-not $have -or $refresh) {
            if (-not $key) {
                if ($have) { return $have }
                throw 'GeoBlock.Source is MaxMind but MaxMindLicenseKey is empty (free key: maxmind.com GeoLite2 sign-up)'
            }
            Write-Host 'Downloading MaxMind GeoLite2 Country database...'
            $zip = Join-Path $GeoDir 'geolite2-country.zip'
            $url = 'https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=' + [uri]::EscapeDataString($key) + '&suffix=zip'
            try {
                Save-Download $url $zip
                $new = Join-Path $GeoDir 'maxmind-new'
                if (Test-Path $new) { Remove-Item -Recurse -Force $new }
                Expand-Archive -Path $zip -DestinationPath $new -Force
                if (-not (Find-MaxMindFiles $new)) { throw 'download did not contain the GeoLite2 Country CSV files' }
                if (Test-Path $mmDir) { Remove-Item -Recurse -Force $mmDir }
                Move-Item $new $mmDir
                Remove-Item -Force $zip -ErrorAction SilentlyContinue
                $gs.DbDate = To-Iso (Get-NowUtc)
            } catch {
                if ($have) { Write-Log ("GEO         download failed, using old database: {0}" -f $_.Exception.Message); return $have }
                throw
            }
            $have = Find-MaxMindFiles $mmDir
        }
        return $have
    }

    # default: DB-IP Lite (free, no account)
    $csv = Join-Path $GeoDir 'dbip-country-lite.csv'
    if (-not (Test-Path $csv) -or $refresh) {
        Write-Host 'Downloading DB-IP Lite country database...'
        $gz = Join-Path $GeoDir 'dbip-country-lite.csv.gz'
        $ok = $false; $lastErr = ''
        foreach ($m in @((Get-Date), (Get-Date).AddMonths(-1))) {
            $url = 'https://download.db-ip.com/free/dbip-country-lite-{0}.csv.gz' -f $m.ToString('yyyy-MM')
            try { Save-Download $url $gz; $ok = $true; break } catch { $lastErr = $_.Exception.Message }
        }
        if ($ok) {
            $in = $null; $zs = $null; $outS = $null
            try {
                $in   = [IO.File]::OpenRead($gz)
                $zs   = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
                $outS = [IO.File]::Create($csv + '.tmp')
                $zs.CopyTo($outS)
            } finally {
                if ($outS) { $outS.Dispose() }; if ($zs) { $zs.Dispose() }; if ($in) { $in.Dispose() }
            }
            Move-Item -Force ($csv + '.tmp') $csv
            Remove-Item -Force $gz -ErrorAction SilentlyContinue
            $gs.DbDate = To-Iso (Get-NowUtc)
        } elseif (Test-Path $csv) {
            Write-Log ("GEO         download failed, using old database: {0}" -f $lastErr)
        } else {
            throw "Could not download the DB-IP country database: $lastErr"
        }
    }
    return [pscustomobject]@{ Kind = 'Range'; File = $csv; Locations = ''; Blocks = @(); Stamp = (Get-Item $csv).LastWriteTimeUtc.ToString('o') }
}

function Read-GeoRanges($db, [string[]]$countries, [bool]$ipv6) {
    $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $countries) { [void]$want.Add($c.Trim()) }
    $list = New-Object System.Collections.Generic.List[object]

    if ($db.Kind -eq 'MaxMind') {
        $ids = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($line in [IO.File]::ReadLines($db.Locations)) {
            $f = $line.Split(',')
            if ($f.Count -ge 5 -and $want.Contains($f[4].Trim('"'))) { [void]$ids.Add($f[0]) }
        }
        foreach ($file in $db.Blocks) {
            if (-not $ipv6 -and $file -match 'IPv6') { continue }
            $first = $true
            foreach ($line in [IO.File]::ReadLines($file)) {
                if ($first) { $first = $false; continue }
                $f = $line.Split(',')
                if ($f.Count -lt 3) { continue }
                $id = $f[1]
                if (-not $id) { $id = $f[2] }
                if ($id -and $ids.Contains($id)) {
                    $r = Get-IpRange $f[0]
                    if ($r) { $list.Add($r) }
                }
            }
        }
    } else {
        # start,end,country  (DB-IP Lite; IP2Location LITE DB1 also works)
        foreach ($line in [IO.File]::ReadLines($db.File)) {
            $f = $line.Split(',')
            if ($f.Count -lt 3) { continue }
            if (-not $want.Contains($f[2].Trim().Trim('"'))) { continue }
            $r = Get-RangeFromPair $f[0] $f[1]
            if ($r -and ($ipv6 -or -not $r.V6)) { $list.Add($r) }
        }
    }
    return , $list.ToArray()
}

function Get-ExemptRanges($cfg) {
    $txt = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
             '192.168.0.0/16', '224.0.0.0/3', '::/127', 'fe80::/10', 'fc00::/7', 'ff00::/8')
    $list = @($txt | ForEach-Object { Get-IpRange $_ })
    $list += @(Get-WhitelistRanges $cfg)
    $list += @(Get-SelfIps | ForEach-Object { Get-IpRange $_ } | Where-Object { $null -ne $_ })
    return $list
}

function Build-GeoBlockList($cfg, $db) {
    $g = $cfg.GeoBlock
    $mode = Get-GeoMode $g
    $countries = @(To-List $g.Countries | ForEach-Object { $_.ToUpper() })
    $bad = @($countries | Where-Object { $_ -notmatch '^[A-Z]{2}$' })
    if ($bad.Count) { throw ("GeoBlock.Countries must be 2-letter codes like SA, AE, IN. Not valid: {0}" -f ($bad -join ', ')) }
    if ($countries.Count -eq 0) { throw 'GeoBlock.Countries is empty' }
    $ipv6 = To-Bool $g.IncludeIPv6

    $sel = @(Read-GeoRanges $db $countries $ipv6)
    if ($sel.Count -eq 0) { throw ("No IP ranges found for {0} in the country database. Check the country codes." -f ($countries -join ', ')) }

    $v4 = Merge-Ranges @($sel | Where-Object { -not $_.V6 })
    $v6 = Merge-Ranges @($sel | Where-Object { $_.V6 })
    if ($mode -eq 'AllowList') {
        $v4 = Invert-Ranges $v4 $false
        if ($ipv6) { $v6 = Invert-Ranges $v6 $true } else { $v6 = @() }
    }
    $ex = @(Get-ExemptRanges $cfg)
    $v4 = Remove-Ranges $v4 (Merge-Ranges @($ex | Where-Object { -not $_.V6 }))
    $v6 = Remove-Ranges $v6 (Merge-Ranges @($ex | Where-Object { $_.V6 }))
    return [pscustomobject]@{ Mode = $mode; Countries = $countries; V4 = @($v4); V6 = @($v6) }
}

function Test-PortInList([int]$port, $ports) {
    foreach ($p in @($ports)) {
        $s = [string]$p
        if ($s -match '^(\d+)\s*-\s*(\d+)$') { if ($port -ge [int]$Matches[1] -and $port -le [int]$Matches[2]) { return $true } }
        elseif ($s -match '^\d+$' -and [int]$s -eq $port) { return $true }
    }
    return $false
}

function Get-AdminConnections {
    $rdp = 3389
    try { $rdp = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction Stop).PortNumber } catch {}
    $adminPorts = @($rdp, 5985, 5986, 22)
    $self = Get-SelfIps
    $out = @()
    $seen = @{}
    try { $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $adminPorts -contains $_.LocalPort }) } catch { return @() }
    foreach ($c in $conns) {
        $ip = Normalize-Ip ([string]$c.RemoteAddress)
        if (-not $ip -or ($self -contains $ip) -or (Test-PrivateIp $ip)) { continue }
        $k = '{0}:{1}' -f $ip, $c.LocalPort
        if ($seen[$k]) { continue }
        $seen[$k] = $true
        $out += [pscustomobject]@{ Ip = $ip; Port = [int]$c.LocalPort }
    }
    return $out
}

function Find-GeoLockout($cfg, $build) {
    $ports = @(To-List $cfg.GeoBlock.Ports)
    $hit = @()
    foreach ($c in @(Get-AdminConnections)) {
        if ($ports.Count -and -not (Test-PortInList $c.Port $ports)) { continue }
        if ((Test-InRanges $c.Ip $build.V4) -or (Test-InRanges $c.Ip $build.V6)) {
            if ($hit -notcontains $c.Ip) { $hit += $c.Ip }
        }
    }
    return $hit
}

function Remove-GeoRules {
    $r = @(Get-NetFirewallRule -Group $GeoGroup -ErrorAction SilentlyContinue)
    if ($r.Count) { $r | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    return $r.Count
}

function Set-GeoRules($cfg, $build) {
    $entries = @(@($build.V4) + @($build.V6) | ForEach-Object { Format-Range $_ })
    $ports = @(To-List $cfg.GeoBlock.Ports)
    [void](Remove-GeoRules)
    $desc = 'SentinelDT geo-block ({0}: {1}). Managed by C:\SentinelDT\sentineldt.ps1 - edit config.json, not this rule' -f $build.Mode, ($build.Countries -join ',')
    $chunks = [math]::Ceiling($entries.Count / $IpsPerRule)
    $made = 0
    for ($i = 0; $i -lt $chunks; $i++) {
        $chunk = $entries[($i * $IpsPerRule)..([math]::Min(($i + 1) * $IpsPerRule, $entries.Count) - 1)]
        if ($ports.Count -eq 0) {
            $n = "SentinelDT-Geo-$($i + 1)"
            New-NetFirewallRule -Name $n -DisplayName $n -Group $GeoGroup -Description $desc -Direction Inbound -Action Block `
                -Protocol Any -Profile Any -RemoteAddress $chunk -ErrorAction Stop | Out-Null
            $made++
        } else {
            foreach ($proto in @('TCP', 'UDP')) {
                $n = "SentinelDT-Geo-$proto-$($i + 1)"
                New-NetFirewallRule -Name $n -DisplayName $n -Group $GeoGroup -Description $desc -Direction Inbound -Action Block `
                    -Protocol $proto -LocalPort $ports -Profile Any -RemoteAddress $chunk -ErrorAction Stop | Out-Null
                $made++
            }
        }
    }
    return [pscustomobject]@{ Rules = $made; Entries = $entries.Count }
}

function Invoke-GeoUpdateCore([bool]$interactive, [bool]$force) {
    $cfg = Get-Config
    $gs  = Read-JsonFile $GeoStatusFile
    $sig = Get-GeoSignature $cfg
    try {
        if (-not (To-Bool $cfg.GeoBlock.Enabled)) {
            $n = Remove-GeoRules
            if ($n) {
                Write-Log 'GEO-OFF     geo-blocking turned off, rules removed'
                Write-Evt 1006 'SentinelDT geo-blocking is OFF, geo firewall rules removed' 'Information'
            }
            $gs.Result = 'Off'; $gs.Signature = ''; $gs.RuleCount = 0
            Write-Host 'Geo-blocking is off in config.json (GeoBlock.Enabled = false).' -ForegroundColor Yellow
            return
        }
        $gs.LastAttempt = To-Iso (Get-NowUtc)
        $gs.LastAttemptSig = $sig

        Write-Host 'Geo-block: loading country database...'
        $db = Get-GeoDb $cfg $gs (Test-GeoDbOld $cfg $gs)
        Write-Host 'Geo-block: building block list...'
        $build = Build-GeoBlockList $cfg $db

        # never lock out an admin who is connected right now
        $lock = @(Find-GeoLockout $cfg $build)
        if ($lock.Count -and $interactive -and -not $force) {
            foreach ($ip in $lock) {
                Write-Host ''
                Write-Host ("WARNING: you are connected from {0}, and geo-blocking would block it." -f $ip) -ForegroundColor Red
                $ans = Read-Host ("Add {0} to the whitelist now? (Y/n)" -f $ip)
                if ($ans -eq '' -or $ans -match '^(?i)y') {
                    [void](Add-WhitelistEntry $ip)
                    $r = Get-IpRange $ip
                    if ($r.V6) { $build.V6 = @(Remove-Ranges $build.V6 @($r)) } else { $build.V4 = @(Remove-Ranges $build.V4 @($r)) }
                }
            }
            $lock = @(Find-GeoLockout $cfg $build)
            $sig = Get-GeoSignature (Get-Config)
            $gs.LastAttemptSig = $sig
        }
        if ($lock.Count -and -not $force) {
            $msg = 'SentinelDT geo-block NOT applied: it would block admin IP(s) connected right now: {0}. Whitelist them (sentineldt.ps1 -Whitelist IP) or run sentineldt.ps1 -GeoUpdate -Force.' -f ($lock -join ', ')
            Write-Log ('GEO-SKIP    ' + $msg)
            Write-Evt 1007 $msg 'Warning'
            Write-Host $msg -ForegroundColor Red
            $gs.Result = 'Not applied: would block connected admin ' + ($lock -join ', ')
            return
        }

        $res = Set-GeoRules $cfg $build
        $gs.Signature = $sig
        $gs.Result    = 'Applied'
        $gs.BuiltAt   = To-Iso (Get-NowUtc)
        $gs.RuleCount = $res.Rules
        $gs.Entries   = $res.Entries
        $gs.Mode      = $build.Mode
        $gs.Countries = ($build.Countries -join ',')
        $gs.DbStamp   = $db.Stamp
        if (-not $gs.DbDate) { $gs.DbDate = To-Iso (Get-NowUtc) }
        $msg = 'SentinelDT geo-block updated: {0} {1}, {2} blocked ranges in {3} firewall rules' -f $build.Mode, ($build.Countries -join ','), $res.Entries, $res.Rules
        Write-Log ('GEO         ' + $msg)
        Write-Evt 1006 $msg 'Information'
        Write-Host $msg -ForegroundColor Green
    } catch {
        $msg = 'SentinelDT geo-block update FAILED: {0}' -f $_.Exception.Message
        Write-Log ('GEO-ERROR   ' + $msg)
        Write-Evt 1007 $msg 'Warning'
        Write-Host $msg -ForegroundColor Red
        $gs.Result = 'Error: ' + $_.Exception.Message
    } finally {
        try { Write-JsonFile $GeoStatusFile $gs } catch {}
    }
}

function Invoke-GeoUpdate([bool]$interactive, [bool]$force) {
    Invoke-WithLock { Invoke-GeoUpdateCore $interactive $force } $GeoMutex 5000
}

function Invoke-GeoCheck($cfg) {
    $gs = Read-JsonFile $GeoStatusFile
    if (-not (To-Bool $cfg.GeoBlock.Enabled)) {
        if (@(Get-NetFirewallRule -Group $GeoGroup -ErrorAction SilentlyContinue).Count) {
            [void](Remove-GeoRules)
            Write-Log 'GEO-OFF     geo-blocking turned off, rules removed'
            Write-Evt 1006 'SentinelDT geo-blocking is OFF, geo firewall rules removed' 'Information'
            $gs.Result = 'Off'; $gs.Signature = ''; $gs.RuleCount = 0
            Write-JsonFile $GeoStatusFile $gs
        }
        return
    }
    $sig = Get-GeoSignature $cfg
    $why = ''
    if ([string]$gs.Signature -ne $sig) { $why = 'settings changed' }
    elseif (@(Get-NetFirewallRule -Group $GeoGroup -ErrorAction SilentlyContinue).Count -eq 0) { $why = 'rules missing' }
    elseif (Test-GeoDbOld $cfg $gs) { $why = 'database update due' }
    if (-not $why) { return }
    $last = From-Iso ([string]$gs.LastAttempt)
    if ([string]$gs.LastAttemptSig -eq $sig -and $null -ne $last -and ((Get-NowUtc) - $last).TotalMinutes -lt 60) { return }
    $t = Get-ScheduledTask -TaskName $GeoTask -ErrorAction SilentlyContinue
    if ($t -and $t.State -ne 'Running') {
        Start-ScheduledTask -TaskName $GeoTask -ErrorAction SilentlyContinue
        Write-Log ("GEO         update started ({0})" -f $why)
    }
}

# ===================== 3. RANSOMWARE GUARD =====================

function Get-ExistingFolders($list) {
    $out = @()
    foreach ($x in @($list)) {
        if (-not $x) { continue }
        if (-not (Test-Path -LiteralPath $x -PathType Container)) { continue }
        $full = [IO.Path]::GetFullPath($x)
        if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
        if ($out -notcontains $full) { $out += $full }
    }
    return $out
}

function Get-SqlGuardFolders($cfg) {
    $g = $cfg.RansomwareGuard
    $backup = @(To-List $g.SqlBackupFolders)
    $data = @()
    if (To-Bool $g.SqlAutoDetectFolders) {
        foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server')) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'MSSQL*.*' })) {
                $p = Get-ItemProperty -LiteralPath (Join-Path $inst.PSPath 'MSSQLServer') -ErrorAction SilentlyContinue
                if ($p) {
                    if ($p.BackupDirectory) { $backup += [string]$p.BackupDirectory }
                    if ($p.DefaultData) { $data += [string]$p.DefaultData }
                    if ($p.DefaultLog) { $data += [string]$p.DefaultLog }
                }
                $s = Get-ItemProperty -LiteralPath (Join-Path $inst.PSPath 'Setup') -ErrorAction SilentlyContinue
                if ($s -and $s.SQLDataRoot) { $data += (Join-Path ([string]$s.SQLDataRoot) 'DATA') }
            }
        }
    }
    return [pscustomobject]@{ Backup = @(Get-ExistingFolders $backup); Data = @(Get-ExistingFolders $data) }
}

function Get-GuardFolders($cfg) {
    $f = @(To-List $cfg.RansomwareGuard.Folders)
    if ($f.Count -eq 0) {
        try {
            $f = @(Get-SmbShare -ErrorAction Stop | Where-Object {
                -not $_.Special -and $_.Path -and $_.Name -notmatch '\$$' -and $_.Name -notmatch '^(?i)(SYSVOL|NETLOGON)$'
            } | ForEach-Object { $_.Path })
        } catch { $f = @() }
    }
    $sql = Get-SqlGuardFolders $cfg
    $all = @(Get-ExistingFolders (@($f) + @($sql.Backup) + @($sql.Data)))
    # a folder inside another watched folder is already covered (subfolders are watched)
    $out = @()
    foreach ($x in $all) {
        $inside = $false
        foreach ($y in $all) {
            if ($y -ne $x -and $x.StartsWith($y.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $inside = $true; break }
        }
        if (-not $inside) { $out += $x }
    }
    return $out
}

function Get-CanaryPaths($cfg, $folders) {
    $out = @()
    foreach ($folder in @($folders)) {
        foreach ($n in @(To-List $cfg.RansomwareGuard.CanaryNames)) { $out += (Join-Path $folder $n) }
    }
    foreach ($folder in @((Get-SqlGuardFolders $cfg).Backup)) {
        foreach ($n in @(To-List $cfg.RansomwareGuard.SqlCanaryNames)) {
            $p = Join-Path $folder $n
            if ($out -notcontains $p) { $out += $p }
        }
    }
    return $out
}

function Set-CanaryAudit([string]$path) {
    $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $rights   = [System.Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership'
    $rule     = New-Object System.Security.AccessControl.FileSystemAuditRule($everyone, $rights, 'None', 'None', 'Success')
    $fi  = New-Object System.IO.FileInfo($path)
    $acl = $fi.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
    $acl.AddAuditRule($rule)
    $fi.SetAccessControl($acl)
}

function New-Canaries($paths) {
    $script:GuardSuppressUntil = (Get-Date).AddSeconds(5)
    $made = 0
    foreach ($p in @($paths)) {
        try {
            if (-not (Test-Path -LiteralPath $p)) {
                [IO.File]::WriteAllText($p, $CanaryText)
                # backup bait gets a date far ahead, so "delete backups older than N days" clean-up jobs leave it alone
                if ($p -match '\.(bak|trn)$') { try { (Get-Item -LiteralPath $p).LastWriteTime = (Get-Date).AddYears(10) } catch {} }
                try { Set-CanaryAudit $p } catch { Write-Log ("GUARD       could not set audit on bait file {0}: {1}" -f $p, $_.Exception.Message) }
                $made++
            }
        } catch { Write-Log ("GUARD       could not create bait file {0}: {1}" -f $p, $_.Exception.Message) }
    }
    $script:GuardSuppressUntil = (Get-Date).AddSeconds(5)
    return $made
}

# ---------------- file type check (does a .bak still look like a .bak?) ----------------

$MagicKinds = @{
    '.bak' = 'tape'; '.trn' = 'tape'; '.mdf' = 'sqlpage'; '.ndf' = 'sqlpage'; '.ldf' = 'sqlpage'
    '.docx' = 'zip'; '.xlsx' = 'zip'; '.pptx' = 'zip'; '.zip' = 'zip'; '.doc' = 'ole'; '.xls' = 'ole'; '.ppt' = 'ole'
    '.pdf' = 'pdf'; '.jpg' = 'jpg'; '.jpeg' = 'jpg'; '.png' = 'png'; '.gif' = 'gif'; '.bmp' = 'bmp'
    '.tif' = 'tif'; '.tiff' = 'tif'; '.7z' = '7z'; '.rar' = 'rar'
}

function Test-Bytes($b, [int]$n, [int]$at, [int[]]$want) {
    if ($n -lt $at + $want.Count) { return $false }
    for ($i = 0; $i -lt $want.Count; $i++) { if ($b[$at + $i] -ne $want[$i]) { return $false } }
    return $true
}

function Test-Magic($b, [int]$n, [string]$kind) {
    switch ($kind) {
        'tape'    { return (Test-Bytes $b $n 0 @(0x54, 0x41, 0x50, 0x45)) }
        'sqlpage' { return (Test-Bytes $b $n 0 @(0x01, 0x0F)) }
        'zip'     { return ((Test-Bytes $b $n 0 @(0x50, 0x4B, 0x03, 0x04)) -or (Test-Bytes $b $n 0 @(0x50, 0x4B, 0x05, 0x06)) -or (Test-Bytes $b $n 0 @(0x50, 0x4B, 0x07, 0x08))) }
        'ole'     { return (Test-Bytes $b $n 0 @(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) }
        'pdf'     {
            $lim = [math]::Min($n, 1024) - 4
            for ($i = 0; $i -le $lim; $i++) { if (Test-Bytes $b $n $i @(0x25, 0x50, 0x44, 0x46)) { return $true } }
            return $false
        }
        'jpg'     { return (Test-Bytes $b $n 0 @(0xFF, 0xD8, 0xFF)) }
        'png'     { return (Test-Bytes $b $n 0 @(0x89, 0x50, 0x4E, 0x47)) }
        'gif'     { return (Test-Bytes $b $n 0 @(0x47, 0x49, 0x46, 0x38)) }
        'bmp'     { return (Test-Bytes $b $n 0 @(0x42, 0x4D)) }
        'tif'     { return ((Test-Bytes $b $n 0 @(0x49, 0x49, 0x2A, 0x00)) -or (Test-Bytes $b $n 0 @(0x4D, 0x4D, 0x00, 0x2A))) }
        '7z'      { return (Test-Bytes $b $n 0 @(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) }
        'rar'     { return (Test-Bytes $b $n 0 @(0x52, 0x61, 0x72, 0x21)) }
    }
    return $false
}

function Get-Entropy($b, [int]$n) {
    if ($n -le 0) { return 0.0 }
    $c = New-Object int[] 256
    for ($i = 0; $i -lt $n; $i++) { $c[$b[$i]]++ }
    $h = 0.0
    foreach ($x in $c) { if ($x) { $p = $x / $n; $h -= $p * [math]::Log($p, 2) } }
    return $h
}

function Test-TextLike($b, [int]$n) {
    if ($n -lt 16) { return $false }
    $ok = 0
    for ($i = 0; $i -lt $n; $i++) { $x = $b[$i]; if (($x -ge 32 -and $x -lt 127) -or $x -eq 9 -or $x -eq 10 -or $x -eq 13 -or $x -ge 128) { $ok++ } }
    # UTF-8 text has bytes above 127 too, so also require mostly ASCII
    $ascii = 0
    for ($i = 0; $i -lt $n; $i++) { $x = $b[$i]; if (($x -ge 32 -and $x -lt 127) -or $x -eq 9 -or $x -eq 10 -or $x -eq 13) { $ascii++ } }
    return (($ok / $n) -ge 0.95 -and ($ascii / $n) -ge 0.7)
}

# ok = looks right, bad = looks encrypted, skip = cannot tell
function Test-HeaderBytes($b, [int]$n, [string]$kind) {
    if (-not $kind) { return 'skip' }
    if (Test-Magic $b $n $kind) { return 'ok' }
    if (Test-TextLike $b $n) { return 'ok' }
    if ($n -lt 256) { return 'skip' }
    if ((Get-Entropy $b $n) -ge 7.0) { return 'bad' }
    return 'ok'
}

# ok / bad / skip / retry (file locked or still empty)
function Test-FileHeader([string]$path, [string]$kind) {
    $fs = $null
    try {
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    } catch [System.IO.FileNotFoundException] { return 'skip'
    } catch [System.IO.DirectoryNotFoundException] { return 'skip'
    } catch { return 'retry' }
    try {
        if ($fs.Length -eq 0) { return 'retry' }
        $b = New-Object byte[] 4096
        $n = $fs.Read($b, 0, 4096)
        return (Test-HeaderBytes $b $n $kind)
    } catch { return 'retry'
    } finally { $fs.Dispose() }
}

function New-ExtSet($list) {
    $s = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @(To-List $list)) { if (-not $x.StartsWith('.')) { $x = '.' + $x }; [void]$s.Add($x) }
    return , $s
}

function Test-RansomSign([string]$path, $extSet, $notes) {
    $name = [IO.Path]::GetFileName($path)
    if (-not $name) { return $null }
    $ext = [IO.Path]::GetExtension($name)
    if ($ext -and $extSet.Contains($ext)) { return "ransomware file extension $ext" }
    foreach ($pat in @($notes)) { if ($pat -and $name -like $pat) { return "ransom note name $name" } }
    return $null
}

function Get-SlowWindows($g) {
    $out = @()
    foreach ($w in @($g.SlowAttackWindows)) {
        if ($null -eq $w) { continue }
        $f = To-Int $w.Files 0
        $m = To-Int $w.Minutes 0
        if ($w -is [System.Collections.IDictionary]) { $f = To-Int $w['Files'] 0; $m = To-Int $w['Minutes'] 0 }
        if ($f -ge 10 -and $m -ge 1) { $out += [pscustomobject]@{ Files = $f; Minutes = $m } }
    }
    return $out
}

function Get-ExampleText($paths, [int]$max) {
    $l = @($paths | Select-Object -First $max)
    $t = $l -join ', '
    if (@($paths).Count -gt $max) { $t += ', ...' }
    return $t
}

function Get-LogonIp([uint64]$logonId) {
    $xp = "*[System[EventID=4624] and EventData[Data[@Name='TargetLogonId']='0x{0:x}']]" -f $logonId
    try {
        $e = Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 1 -ErrorAction Stop
        return (Normalize-Ip ([string]$e.Properties[18].Value))
    } catch { return $null }
}

function Get-CanaryAuditSources([string]$canary) {
    # needs File System auditing (enabled by the guard) and the audit rule on the bait file
    $out = @()
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = (Get-Date).AddSeconds(-90) } -MaxEvents 500 -ErrorAction Stop) } catch { return @() }
    $tail = $canary
    if ($canary.Length -gt 2 -and $canary[1] -eq ':') { $tail = $canary.Substring(2) }
    $seen = @{}
    foreach ($e in $ev) {
        $obj = [string]$e.Properties[6].Value
        if (-not ($obj -ieq $canary -or $obj.EndsWith($tail, [StringComparison]::OrdinalIgnoreCase))) { continue }
        $logonId = [uint64]0
        try { $logonId = [uint64]$e.Properties[3].Value } catch {}
        $proc = [string]$e.Properties[11].Value
        if ($logonId -eq 0x3e7 -and $proc -match 'powershell') { continue }   # our own guard
        $user = '{0}\{1}' -f $e.Properties[2].Value, $e.Properties[1].Value
        $ip = $null
        if ($logonId) { $ip = Get-LogonIp $logonId }
        $k = '{0}|{1}' -f $ip, $user
        if ($seen[$k]) { continue }
        $seen[$k] = $true
        $out += [pscustomobject]@{ Ip = $ip; User = $user; Process = $proc; Score = 5 }
    }
    return $out
}

function Find-RansomwareSource($paths, [string]$canary) {
    $exact = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $dirs  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in (@($paths) + @($canary))) {
        if (-not $p) { continue }
        [void]$exact.Add($p)
        $d = [IO.Path]::GetDirectoryName($p)
        if ($d) { [void]$dirs.Add($d) }
    }
    $scores = @{}
    for ($try = 0; $try -lt 4; $try++) {
        $open = @()
        try { $open = @(Get-SmbOpenFile -ErrorAction Stop) } catch {}
        foreach ($f in $open) {
            $fp = [string]$f.Path
            if (-not $fp) { continue }
            $sc = 0
            if ($exact.Contains($fp)) { $sc = 3 }
            else {
                $fd = $null
                try { $fd = [IO.Path]::GetDirectoryName($fp) } catch {}
                if ($fd -and $dirs.Contains($fd)) { $sc = 1 }
            }
            if ($sc -eq 0) { continue }
            $ip = Resolve-ClientIp ([string]$f.ClientComputerName)
            $key = '{0}|{1}' -f $ip, $f.ClientUserName
            if (-not $scores.ContainsKey($key)) { $scores[$key] = [pscustomobject]@{ Ip = $ip; User = [string]$f.ClientUserName; Process = 'SMB'; Score = 0 } }
            $scores[$key].Score += $sc
        }
        if ($scores.Count) { break }
        Start-Sleep -Milliseconds 400
    }
    if ($canary) {
        foreach ($c in @(Get-CanaryAuditSources $canary)) {
            $key = '{0}|{1}' -f $c.Ip, $c.User
            if ($scores.ContainsKey($key)) { $scores[$key].Score += 5 } else { $scores[$key] = $c }
        }
    }
    if ($scores.Count -eq 0) { return @() }
    $max = ($scores.Values | Measure-Object -Property Score -Maximum).Maximum
    return @($scores.Values | Where-Object { $_.Score -eq $max })
}

function Add-RansomwareBan([string]$ip, [string]$user, [string]$source = 'Ransomware') {
    $name = Get-RwRuleName $ip
    try {
        if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name $name -DisplayName "SentinelDT ransomware block $ip" -Group $RwGroup `
                -Description 'Blocked by the SentinelDT ransomware guard. Remove with: sentineldt.ps1 -Unban IP' `
                -Direction Inbound -Action Block -Protocol Any -Profile Any -RemoteAddress $ip -ErrorAction Stop | Out-Null
        }
    } catch {
        Write-Log ("ERROR       ransomware firewall block {0}: {1}" -f $ip, $_.Exception.Message)
        return $false
    }
    Invoke-WithLock {
        $h = Load-State
        $e = $h[$ip]
        if (-not $e) { $e = New-Entry $ip; $h[$ip] = $e }
        $e.BanCount    = [int]$e.BanCount + 1
        $e.Permanent   = $true
        $e.BannedUntil = ''
        $e.LastBan     = To-Iso (Get-NowUtc)
        $e.LastUser    = $user
        $e.Source      = $source
        Save-State $h
        try { Sync-Firewall $h } catch {}
    } $MainMutex 120000
    return $true
}

function Disable-Culprit([string]$user, $cfg) {
    $never = @(To-List $cfg.RansomwareGuard.NeverDisableAccounts)
    $dom = ''; $name = $user
    if ($user -match '^(.+?)\\(.+)$') { $dom = $Matches[1]; $name = $Matches[2] }
    elseif ($user -match '^(.+)@(.+)$') { $name = $Matches[1]; $dom = $Matches[2] }
    if (-not $name) { return 'no account to disable' }
    if (($never -contains $name) -or ($never -contains $user)) { return "account $user NOT disabled (in NeverDisableAccounts)" }
    if ($name -match '^(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|-)$' -or $name.EndsWith('$')) { return "account $user NOT disabled (system or computer account)" }
    $isLocal = (-not $dom) -or ($dom -ieq $env:COMPUTERNAME) -or ($dom -eq '.') -or ($dom -match '^(?i)(BUILTIN|NT AUTHORITY)$')
    try {
        if ($isLocal) {
            $sid = ''
            try { $sid = (New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, $name)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
            if ($sid -match '-500$') { return "account $user NOT disabled (built-in Administrator)" }
            if (Get-Command Disable-LocalUser -ErrorAction SilentlyContinue) {
                Disable-LocalUser -Name $name -ErrorAction Stop
            } else {
                & net.exe user $name /active:no | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "net user exit code $LASTEXITCODE" }
            }
            return "local account $name disabled"
        }
        if (-not (Get-Command Disable-ADAccount -ErrorAction SilentlyContinue)) { Import-Module ActiveDirectory -ErrorAction SilentlyContinue }
        if (Get-Command Disable-ADAccount -ErrorAction SilentlyContinue) {
            $adu = Get-ADUser -Identity $name -ErrorAction Stop
            if ($adu.SID.Value -match '-500$') { return "account $user NOT disabled (built-in domain Administrator)" }
            Disable-ADAccount -Identity $adu -ErrorAction Stop
            return "domain account $user disabled"
        }
        return "domain account $user NOT disabled (ActiveDirectory module missing here; disable it on the domain controller)"
    } catch {
        return ("account {0} disable FAILED: {1}" -f $user, $_.Exception.Message)
    }
}

function Close-CulpritSessions($s) {
    try {
        $sess = @(Get-SmbSession -ErrorAction Stop | Where-Object {
            ($s.Ip -and (Resolve-ClientIp ([string]$_.ClientComputerName)) -eq $s.Ip) -or ($s.User -and ([string]$_.ClientUserName) -ieq $s.User)
        })
        if ($sess.Count -eq 0) { return 'no open SMB session' }
        $sess | Close-SmbSession -Force -ErrorAction Stop
        return ('{0} SMB session(s) closed' -f $sess.Count)
    } catch {
        return ('closing SMB sessions FAILED: {0}' -f $_.Exception.Message)
    }
}

function Save-GuardStatus([hashtable]$changes) {
    $gs = Read-JsonFile $GuardStatusFile
    foreach ($k in $changes.Keys) { $gs[$k] = $changes[$k] }
    try { Write-JsonFile $GuardStatusFile $gs } catch {}
}

function Get-QuserSessionIds([string]$text, [string]$name) {
    $ids = @()
    foreach ($line in @($text -split "`r?`n")) {
        $t = @(($line.Trim().TrimStart('>')) -split '\s+' | Where-Object { $_ })
        if ($t.Count -lt 3) { continue }
        if ($t[0] -ine $name) { continue }
        foreach ($x in $t[1..($t.Count - 1)]) { if ($x -match '^\d+$') { $ids += [int]$x; break } }
    }
    return $ids
}

function Stop-UserSessions([string]$user) {
    $name = $user
    if ($user -match '\\(.+)$') { $name = $Matches[1] }
    if (-not $name -or $name -match '^(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|-)$') { return 'no session to log off' }
    try {
        $q = (& quser.exe 2>$null) -join "`n"
        $ids = @(Get-QuserSessionIds $q $name)
        if ($ids.Count -eq 0) { return "no logged-on session for $name" }
        foreach ($id in $ids) { & logoff.exe $id 2>$null | Out-Null }
        return ('{0} session(s) of {1} logged off' -f $ids.Count, $name)
    } catch { return ('log off FAILED: {0}' -f $_.Exception.Message) }
}

function Test-SystemAccount([string]$user) {
    $name = $user
    if ($user -match '\\(.+)$') { $name = $Matches[1] }
    return ((-not $name) -or $name -match '^(?i)(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|-)$' -or $name.EndsWith('$'))
}

# block the IP, log off and/or disable the account; returns what was done
function Invoke-CulpritBlock($cfg, [string]$ip, [string]$user, [string]$source, [bool]$logoff, [bool]$disable) {
    $g = $cfg.RansomwareGuard
    $acts = @()
    if ($ip) {
        $wl = Get-WhitelistRanges $cfg
        $isLoop = [System.Net.IPAddress]::IsLoopback([System.Net.IPAddress]::Parse($ip))
        if ($isLoop -or ((Get-SelfIps) -contains $ip)) { $acts += "IP $ip NOT blocked (this server)" }
        elseif ((Test-InRanges $ip $wl) -and (To-Bool $g.WhitelistExempt)) { $acts += "IP $ip NOT blocked (whitelisted and WhitelistExempt = true)" }
        elseif ((Test-PrivateIp $ip) -and -not (To-Bool $g.IncludePrivateIps)) { $acts += "IP $ip NOT blocked (private IP and IncludePrivateIps = false)" }
        elseif (Add-RansomwareBan $ip $user $source) { $acts += "IP $ip blocked permanently" }
        else { $acts += "IP $ip block FAILED" }
    } else { $acts += 'no remote IP (local session or program)' }
    if ($logoff -and $user) { $acts += (Stop-UserSessions $user) }
    if ($disable -and $user) { $acts += (Disable-Culprit $user $cfg) }
    return $acts
}

function Invoke-RansomwareResponse($cfg, [string]$reason, $paths, [string]$canary, [string]$what = '') {
    $g = $cfg.RansomwareGuard
    $alertOnly = To-Bool $g.AlertOnly
    $sources = @(Find-RansomwareSource $paths $canary)
    if (-not $what) {
        if ($canary) { $what = "bait file changed: $canary" }
        else { $what = '{0} files changed within {1} seconds, for example {2}' -f @($paths).Count, (To-Int $g.MassChangeSeconds 10), @($paths)[0] }
    }

    if ($sources.Count -eq 0) {
        $msg = 'SentinelDT RANSOMWARE ALERT ({0}). Source not found: no SMB client had these files open (maybe a program on this server). Nothing was blocked automatically - check the server now.' -f $what
        Write-Log ('RANSOMWARE  ' + $msg)
        Write-Evt 1005 $msg 'Error'
        Save-GuardStatus @{ LastAlert = (To-Iso (Get-NowUtc)); LastAlertText = $msg }
        return
    }

    foreach ($s in $sources) {
        $acts = @()
        $weak = (-not $canary) -and ([int]$s.Score -lt 2)
        if ($alertOnly) {
            $acts += 'alert only (AlertOnly = true), nothing blocked'
        } elseif ($weak) {
            $acts += 'weak match (only had one file open in the same folder), nothing blocked - check this user'
        } else {
            if ($s.Ip -and (To-Bool $g.BanIp)) { $acts += @(Invoke-CulpritBlock $cfg $s.Ip $s.User 'Ransomware' $false $false) }
            if ($s.User -and (To-Bool $g.DisableAccount)) { $acts += (Disable-Culprit $s.User $cfg) }
            if (To-Bool $g.CloseSmbSession) { $acts += (Close-CulpritSessions $s) }
        }
        $msg = 'SentinelDT RANSOMWARE DETECTED ({0}). Source: ip={1} user={2} process={3}. Actions: {4}' -f $what, $s.Ip, $s.User, $s.Process, ($acts -join '; ')
        Write-Log ('RANSOMWARE  ' + $msg)
        Write-Evt 1005 $msg 'Error'
        Save-GuardStatus @{ LastAlert = (To-Iso (Get-NowUtc)); LastAlertText = $msg }
    }
}

# ---------------- SQL Server service watch ----------------

function Get-SqlServices {
    $out = @{}
    foreach ($s in @(Get-Service -Name 'MSSQLSERVER', 'MSSQL$*' -ErrorAction SilentlyContinue)) { $out[$s.Name] = [string]$s.Status }
    return $out
}

# who ran a command that stops SQL Server in the last few minutes (needs process auditing, set on install)
function Find-SqlStopCommand {
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = (Get-Date).AddMinutes(-3) } -MaxEvents 3000 -ErrorAction Stop) } catch { return $null }
    foreach ($e in $ev) {
        $cmd = [string]$e.Properties[8].Value
        if ($cmd -match '(?i)((net1?|sc)(\.exe)?["]?\s+stop\s+["]?(mssql|sqlserver|sqlagent|MSSQL\$))|(stop-service.*(mssql|sql))|(taskkill.*sqlservr)') {
            $logonId = [uint64]0
            try { $logonId = [uint64]$e.Properties[3].Value } catch {}
            return [pscustomobject]@{ User = ('{0}\{1}' -f $e.Properties[2].Value, $e.Properties[1].Value); LogonId = $logonId; Cmd = $cmd }
        }
    }
    return $null
}

function Invoke-SqlStopResponse($cfg, [string]$svc) {
    $g = $cfg.RansomwareGuard
    $block = ([string]$g.SqlServiceStopAction -match '^(?i)block') -and -not (To-Bool $g.AlertOnly)
    $who = Find-SqlStopCommand
    $text = 'who stopped it is not known (stopped by a program or service, or process auditing is off)'
    $acts = @()
    $type = 'Warning'
    if ($who) {
        $ip = $null
        if ($who.LogonId) { $ip = Get-LogonIp $who.LogonId }
        $text = 'stopped by user={0} ip={1} command: {2}' -f $who.User, $ip, $who.Cmd
        if ($block -and -not (Test-SystemAccount $who.User)) {
            $acts = @(Invoke-CulpritBlock $cfg $ip $who.User 'SqlStop' $true $false)
            $type = 'Error'
        }
    }
    if (-not $block) { $acts += 'alert only (SqlServiceStopAction = Alert)' }
    $msg = 'SentinelDT SQL SERVER STOPPED: service {0} is not running any more; {1}. Actions: {2}. If nobody planned this, check the server now.' -f $svc, $text, ($acts -join '; ')
    Write-Log ('SQL-STOP    ' + $msg)
    Write-Evt 1014 $msg $type
    Save-GuardStatus @{ LastAlert = (To-Iso (Get-NowUtc)); LastAlertText = $msg }
}

function Start-GuardLoop($cfg) {
    $g = $cfg.RansomwareGuard
    $cfgStamp = $null
    if (Test-Path $ConfigFile) { $cfgStamp = (Get-Item $ConfigFile).LastWriteTimeUtc }
    $folders = @(Get-GuardFolders $cfg)
    $sqlOn = To-Bool $g.SqlServiceWatch
    $sqlPrev = @{}
    if ($sqlOn) { $sqlPrev = Get-SqlServices }

    if ($folders.Count -eq 0) {
        Write-Log 'GUARD       no folders to watch (no shared folders or SQL folders found; set RansomwareGuard.Folders in config.json)'
        Save-GuardStatus @{ Running = $true; Started = (To-Iso (Get-NowUtc)); Folders = @(); Canaries = 0 }
        while ($true) {
            Start-Sleep -Seconds 10
            if ($sqlOn) {
                $cur = Get-SqlServices
                foreach ($k in @($sqlPrev.Keys)) { if ($sqlPrev[$k] -eq 'Running' -and $cur.ContainsKey($k) -and $cur[$k] -ne 'Running') { Invoke-SqlStopResponse $cfg $k } }
                $sqlPrev = $cur
            }
            $st = $null
            if (Test-Path $ConfigFile) { $st = (Get-Item $ConfigFile).LastWriteTimeUtc }
            if ($st -ne $cfgStamp) { return 'reload' }
            if (@(Get-GuardFolders $cfg).Count) { return 'reload' }
        }
    }

    $useCanary = To-Bool $g.Canary
    $canaryList = @()
    if ($useCanary) { $canaryList = @(Get-CanaryPaths $cfg $folders) }
    $canaries = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $canaryList) { [void]$canaries.Add($p) }
    if ($useCanary) { [void](New-Canaries $canaryList) }

    $ignoreExt = New-ExtSet $g.IgnoreExtensions
    $massOn    = To-Bool $g.MassChange
    $massFiles = [math]::Max(5, (To-Int $g.MassChangeFiles 100))
    $massSec   = [math]::Max(1, (To-Int $g.MassChangeSeconds 10))
    $slow      = @(Get-SlowWindows $g)
    $slowMax   = 0
    foreach ($w in $slow) { if ($w.Minutes -gt $slowMax) { $slowMax = $w.Minutes } }
    $typeOn    = To-Bool $g.FileTypeCheck
    $typeSet   = New-ExtSet $g.FileTypes
    $badLimit  = [math]::Max(1, (To-Int $g.FileTypeBadLimit 2))
    $badHours  = [math]::Max(1, (To-Int $g.FileTypeBadHours 24))
    $signsOn   = To-Bool $g.RansomSigns
    $ransomExt = New-ExtSet $g.RansomExtensions
    $notes     = @(To-List $g.RansomNoteNames)

    $watchers = New-Object System.Collections.Generic.List[object]
    $ids = New-Object System.Collections.Generic.List[string]
    $i = 0
    foreach ($folder in $folders) {
        try {
            $w = New-Object System.IO.FileSystemWatcher($folder)
            $w.IncludeSubdirectories = $true
            $w.InternalBufferSize = 65536
            $w.NotifyFilter = [System.IO.NotifyFilters]'FileName, LastWrite, Size'
            foreach ($evName in @('Created', 'Changed', 'Deleted', 'Renamed', 'Error')) {
                $sid = 'SentinelDTGuard_{0}_{1}' -f $i, $evName
                Register-ObjectEvent -InputObject $w -EventName $evName -SourceIdentifier $sid | Out-Null
                $ids.Add($sid)
            }
            $w.EnableRaisingEvents = $true
            $watchers.Add($w)
            $i++
        } catch {
            Write-Log ("GUARD       cannot watch {0}: {1}" -f $folder, $_.Exception.Message)
        }
    }
    $slowText = @($slow | ForEach-Object { '{0} files / {1} min' -f $_.Files, $_.Minutes }) -join ', '
    Write-Log ("GUARD       started: watching {0} folder(s): {1}; bait files: {2}; mass change: {3}; slow windows: {4}; file type check: {5}; ransomware signs: {6}; SQL service watch: {7}" -f `
        $watchers.Count, ($folders -join ', '), $canaries.Count, $(if ($massOn) { "$massFiles files / $massSec s" } else { 'off' }), $(if ($slowText) { $slowText } else { 'off' }), (OnOff $typeOn), (OnOff $signsOn), (OnOff $sqlOn))
    Save-GuardStatus @{ Running = $true; Started = (To-Iso (Get-NowUtc)); Folders = $folders; Canaries = $canaries.Count; Pid = $PID }

    $recent  = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' ([StringComparer]::OrdinalIgnoreCase)   # mass window
    $hist    = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' ([StringComparer]::OrdinalIgnoreCase)   # slow windows
    $created = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' ([StringComparer]::OrdinalIgnoreCase)   # new files (copies, not attacks)
    $pending = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)     # file type checks
    $bad     = New-Object 'System.Collections.Generic.Dictionary[string,datetime]' ([StringComparer]::OrdinalIgnoreCase)
    $cooldownUntil = [datetime]::MinValue
    $nextHouse = (Get-Date).AddSeconds(30)
    $nextSlow  = (Get-Date).AddSeconds(15)
    $nextSql   = (Get-Date).AddSeconds(10)
    $overflow = $false
    try {
        while ($true) {
            [void](Wait-Event -Timeout 2)
            $events = @(Get-Event | Where-Object { $_.SourceIdentifier -like 'SentinelDTGuard_*' })
            $hit = $null
            $sign = $null
            foreach ($ev in $events) {
                Remove-Event -EventIdentifier $ev.EventIdentifier -ErrorAction SilentlyContinue
                if ($ev.SourceIdentifier -like '*_Error') { $overflow = $true; continue }
                $a = $ev.SourceEventArgs
                if ($null -eq $a) { continue }
                $kind = [string]$a.ChangeType
                $list = @($a.FullPath)
                if ($a -is [System.IO.RenamedEventArgs]) { $list = @($a.OldFullPath, $a.FullPath) }
                foreach ($p in $list) {
                    if (-not $p) { continue }
                    if ($canaries.Contains($p)) {
                        if ($ev.TimeGenerated -lt $script:GuardSuppressUntil) { continue }   # our own re-created bait file
                        if (-not $hit) { $hit = $p }
                        continue
                    }
                    $ext = [IO.Path]::GetExtension($p)
                    if ($signsOn -and -not $sign -and ($kind -eq 'Created' -or ($kind -eq 'Renamed' -and $p -eq $a.FullPath))) {
                        $r = Test-RansomSign $p $ransomExt $notes
                        if ($r) { $sign = @($r, $p) }
                    }
                    if ($typeOn -and $ext -and $typeSet.Contains($ext) -and $kind -ne 'Deleted' -and -not ($kind -eq 'Renamed' -and $p -eq $a.OldFullPath)) {
                        $pending[$p] = @{ Due = $ev.TimeGenerated.AddSeconds(3); Tries = 0 }
                    }
                    if ($ext -and $ignoreExt.Contains($ext)) { continue }
                    if ([IO.Path]::GetFileName($p) -like '~$*') { continue }
                    if ($kind -eq 'Created') { $created[$p] = $ev.TimeGenerated; continue }
                    if ($kind -eq 'Changed' -and $created.ContainsKey($p)) { continue }   # a new file being written
                    if ($massOn) { $recent[$p] = $ev.TimeGenerated }
                    if ($slowMax) { $hist[$p] = $ev.TimeGenerated }
                }
            }
            $now = Get-Date

            if ($hit) {
                Invoke-RansomwareResponse $cfg 'canary' @($recent.Keys) $hit
                [void](New-Canaries $canaryList)
                $recent.Clear(); $hist.Clear()
                $cooldownUntil = $now.AddSeconds(30)
                $overflow = $false
                continue
            }

            if ($sign -and $now -gt $cooldownUntil) {
                Invoke-RansomwareResponse $cfg 'sign' @($sign[1]) $null ('{0}: {1}' -f $sign[0], $sign[1])
                $recent.Clear(); $hist.Clear()
                $cooldownUntil = $now.AddSeconds(30)
            }

            if ($massOn) {
                $cut = $now.AddSeconds(-$massSec)
                foreach ($k in @($recent.Keys)) { if ($recent[$k] -lt $cut) { [void]$recent.Remove($k) } }
                $count = $recent.Count
                if ($overflow) { $count += [int]($massFiles / 2) }
                if ($count -ge $massFiles -and $now -gt $cooldownUntil) {
                    $changed = @($recent.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 200 | ForEach-Object { $_.Key })
                    if ($changed.Count -eq 0) { $changed = @('(too many changes to list)') }
                    Invoke-RansomwareResponse $cfg 'mass-change' $changed $null
                    $recent.Clear(); $hist.Clear()
                    $cooldownUntil = $now.AddSeconds(30)
                }
            }
            $overflow = $false

            # file type check: a file that should start with a known header now looks encrypted
            if ($typeOn -and $pending.Count) {
                $done = 0
                foreach ($k in @($pending.Keys)) {
                    if ($done -ge 50) { break }
                    $pe = $pending[$k]
                    if ($pe.Due -gt $now) { continue }
                    $done++
                    $res = Test-FileHeader $k $MagicKinds[[IO.Path]::GetExtension($k).ToLowerInvariant()]
                    if ($res -eq 'retry' -and $pe.Tries -lt 5) { $pe.Tries++; $pe.Due = $now.AddSeconds(10); continue }
                    [void]$pending.Remove($k)
                    if ($res -eq 'bad') { $bad[$k] = $now; Write-Log ("GUARD       file no longer looks like its type (encrypted?): {0}" -f $k) }
                }
                if ($pending.Count -gt 20000) { $pending.Clear() }
                $bcut = $now.AddHours(-$badHours)
                foreach ($k in @($bad.Keys)) { if ($bad[$k] -lt $bcut) { [void]$bad.Remove($k) } }
                if ($bad.Count -ge $badLimit -and $now -gt $cooldownUntil) {
                    $files = @($bad.Keys)
                    $what = '{0} file(s) no longer look like their file type (encrypted), for example {1}' -f $files.Count, (Get-ExampleText $files 5)
                    Invoke-RansomwareResponse $cfg 'file-type' $files $null $what
                    $bad.Clear()
                    $cooldownUntil = $now.AddSeconds(30)
                }
            }

            # slow attack windows
            if ($slowMax -and $now -gt $nextSlow) {
                $nextSlow = $now.AddSeconds(15)
                $hcut = $now.AddMinutes(-$slowMax)
                foreach ($k in @($hist.Keys)) { if ($hist[$k] -lt $hcut) { [void]$hist.Remove($k) } }
                if ($hist.Count -gt 300000) { $hist.Clear() }
                foreach ($w in $slow) {
                    $wcut = $now.AddMinutes(-$w.Minutes)
                    $inWin = @($hist.GetEnumerator() | Where-Object { $_.Value -ge $wcut } | ForEach-Object { $_.Key })
                    if ($inWin.Count -ge $w.Files -and $now -gt $cooldownUntil) {
                        $what = '{0} files changed within {1} minutes (slow attack window {2} files / {1} min), for example {3}' -f $inWin.Count, $w.Minutes, $w.Files, (Get-ExampleText $inWin 3)
                        Invoke-RansomwareResponse $cfg 'slow-change' @($inWin | Select-Object -Last 200) $null $what
                        $recent.Clear(); $hist.Clear()
                        $cooldownUntil = $now.AddSeconds(30)
                        break
                    }
                }
            }

            # SQL Server service watch
            if ($sqlOn -and $now -gt $nextSql) {
                $nextSql = $now.AddSeconds(10)
                $cur = Get-SqlServices
                foreach ($k in @($sqlPrev.Keys)) { if ($sqlPrev[$k] -eq 'Running' -and $cur.ContainsKey($k) -and $cur[$k] -ne 'Running') { Invoke-SqlStopResponse $cfg $k } }
                $sqlPrev = $cur
            }

            if ($now -gt $nextHouse) {
                $nextHouse = $now.AddSeconds(30)
                $ccut = $now.AddMinutes(-5)
                foreach ($k in @($created.Keys)) { if ($created[$k] -lt $ccut) { [void]$created.Remove($k) } }
                $st = $null
                if (Test-Path $ConfigFile) { $st = (Get-Item $ConfigFile).LastWriteTimeUtc }
                if ($st -ne $cfgStamp) { Write-Log 'GUARD       config.json changed, reloading'; return 'reload' }
                if ($useCanary) {
                    $made = New-Canaries $canaryList
                    if ($made) { Write-Log ("GUARD       re-created {0} missing bait file(s)" -f $made) }
                }
            }
        }
    } finally {
        foreach ($sid in $ids) { Unregister-Event -SourceIdentifier $sid -ErrorAction SilentlyContinue }
        Get-Event -ErrorAction SilentlyContinue | Where-Object { $_.SourceIdentifier -like 'SentinelDTGuard_*' } | Remove-Event -ErrorAction SilentlyContinue
        foreach ($w in $watchers) { try { $w.EnableRaisingEvents = $false; $w.Dispose() } catch {} }
    }
}

function Invoke-Guard {
    $mtx = New-Object System.Threading.Mutex($false, $GuardMutex)
    $got = $false
    try { $got = $mtx.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { $mtx.Dispose(); return }
    try {
        # audit writes to the bait files (event 4663) so the guard can see who changed them
        & auditpol.exe /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
        while ($true) {
            $cfg = Get-Config
            if (-not (To-Bool $cfg.RansomwareGuard.Enabled)) {
                Write-Log 'GUARD       stopped (RansomwareGuard.Enabled = false)'
                break
            }
            $r = Start-GuardLoop $cfg
            if ($r -ne 'reload') { break }
        }
    } catch {
        Write-Log ("GUARD-ERROR {0}" -f $_.Exception.Message)
        Write-Evt 1010 ("SentinelDT ransomware guard error: {0}" -f $_.Exception.Message) 'Warning'
        throw
    } finally {
        Save-GuardStatus @{ Running = $false; Stopped = (To-Iso (Get-NowUtc)) }
        $mtx.ReleaseMutex(); $mtx.Dispose()
    }
}

function Invoke-GuardCheck($cfg) {
    if (-not (To-Bool $cfg.RansomwareGuard.Enabled)) { return }
    $t = Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
    if ($t -and $t.State -ne 'Running' -and $t.State -ne 'Disabled') {
        Start-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
        Write-Log 'GUARD       guard was not running, started it'
    }
}

# ===================== 5. BACKUP DELETION WATCH and 6. COVER-UP WATCH =====================

# returns a short reason when a command line deletes shadow copies or backups, else $null
function Test-BackupDeleteCommand([string]$proc, [string]$cmd) {
    $t = ('{0} {1}' -f $proc, $cmd)
    if (-not $cmd) { return $null }
    $rules = @(
        @('(?i)vssadmin(\.exe)?["]?\s+.*delete\s+shadows', 'vssadmin delete shadows'),
        @('(?i)vssadmin(\.exe)?["]?\s+.*resize\s+shadowstorage', 'vssadmin resize shadowstorage'),
        @('(?i)wmic(\.exe)?["]?\s+.*shadowcopy\s+.*delete', 'wmic shadowcopy delete'),
        @('(?i)win32_shadowcopy.*(delete|remove-)', 'PowerShell Win32_ShadowCopy delete'),
        @('(?i)(remove-ciminstance|remove-wmiobject).*shadowcopy', 'PowerShell shadow copy delete'),
        @('(?i)wbadmin(\.exe)?["]?\s+.*delete\s+(catalog|systemstatebackup|backup)', 'wbadmin delete backup'),
        @('(?i)bcdedit(\.exe)?["]?\s+.*recoveryenabled\s+(no|off|false)', 'bcdedit recoveryenabled no'),
        @('(?i)bcdedit(\.exe)?["]?\s+.*bootstatuspolicy\s+ignoreallfailures', 'bcdedit bootstatuspolicy ignoreallfailures'),
        @('(?i)diskshadow(\.exe)?["]?\s+.*delete\s+shadows', 'diskshadow delete shadows'),
        @('(?i)wevtutil(\.exe)?["]?\s+(cl|clear-log)\s', 'wevtutil clear log')
    )
    foreach ($r in $rules) { if ($t -match $r[0]) { return $r[1] } }
    return $null
}

function Get-WatchSince($ws, [string]$key, [datetime]$now) {
    $t = From-Iso ([string]$ws[$key])
    if ($null -eq $t -or $t -gt $now -or $t -lt $now.AddHours(-24)) { return $null }
    return $t
}

function Test-Handled($ws, [string]$key) { return (@($ws.Handled) -contains $key) }
function Add-Handled($ws, [string]$key) {
    $l = @(@($ws.Handled) | Where-Object { $_ }) + @($key)
    if ($l.Count -gt 500) { $l = @($l | Select-Object -Last 500) }
    $ws.Handled = $l
}

function Invoke-CommandWatch($cfg, $ws, [datetime]$now) {
    $cw = $cfg.CommandWatch
    if (-not (To-Bool $cw.Enabled)) { return }
    $since = Get-WatchSince $ws 'CommandSince' $now
    $ws.CommandSince = To-Iso $now
    if ($null -eq $since) { return }   # first run starts now
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since.AddSeconds(-5).ToLocalTime() } -MaxEvents 20000 -ErrorAction Stop) } catch { return }
    $block = ([string]$cw.Action -match '^(?i)block') -and -not (To-Bool $cfg.RansomwareGuard.AlertOnly)
    foreach ($e in $ev) {
        $why = Test-BackupDeleteCommand ([string]$e.Properties[5].Value) ([string]$e.Properties[8].Value)
        if (-not $why) { continue }
        $key = 'cmd-{0}' -f $e.RecordId
        if (Test-Handled $ws $key) { continue }
        Add-Handled $ws $key
        $user = '{0}\{1}' -f $e.Properties[2].Value, $e.Properties[1].Value
        $logonId = [uint64]0
        try { $logonId = [uint64]$e.Properties[3].Value } catch {}
        $ip = $null
        if ($logonId -and $logonId -ne 0x3e7) { $ip = Get-LogonIp $logonId }
        $acts = @()
        if (-not $block) { $acts += 'alert only (CommandWatch.Action = Alert)' }
        elseif (Test-SystemAccount $user) { $acts += 'run by a system account, alert only' }
        else { $acts += @(Invoke-CulpritBlock $cfg $ip $user 'BackupDelete' (To-Bool $cw.LogoffSession) (To-Bool $cw.DisableAccount)) }
        $msg = 'SentinelDT BACKUP DELETION COMMAND ({0}) at {1}: user={2} ip={3} command: {4}. Actions: {5}' -f $why, $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $user, $ip, ([string]$e.Properties[8].Value), ($acts -join '; ')
        Write-Log ('BACKUP-DEL  ' + $msg)
        Write-Evt 1017 $msg 'Error'
    }
}

function Get-SidName([string]$sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $sid }
}

function Invoke-TrackWatch($cfg, $ws, [datetime]$now) {
    $tw = $cfg.TrackWatch
    if (-not (To-Bool $tw.Enabled)) { return }
    $since = Get-WatchSince $ws 'TrackSince' $now
    $ws.TrackSince = To-Iso $now
    if ($null -eq $since) { return }
    $start = $since.AddSeconds(-5).ToLocalTime()
    $found = New-Object System.Collections.Generic.List[object]

    if (To-Bool $tw.LogCleared) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = $start } -MaxEvents 50 -ErrorAction Stop)) {
                $found.Add(@(('sec-{0}' -f $e.RecordId), ('Security event log CLEARED by {0}\{1}' -f $e.Properties[2].Value, $e.Properties[1].Value), $e.TimeCreated))
            }
        } catch {}
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 104; StartTime = $start } -MaxEvents 50 -ErrorAction Stop)) {
                if ([string]$e.ProviderName -notmatch 'Eventlog') { continue }
                $found.Add(@(('sys-{0}' -f $e.RecordId), ('an event log was CLEARED: {0}' -f (([string]$e.Message) -replace '\s+', ' ')), $e.TimeCreated))
            }
        } catch {}
    }

    if (To-Bool $tw.NewAdmins) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4728, 4732, 4756; StartTime = $start } -MaxEvents 200 -ErrorAction Stop)) {
                if ($e.Id -eq 4720) {
                    $found.Add(@(('sec-{0}' -f $e.RecordId), ('new account {0}\{1} created by {2}\{3}' -f $e.Properties[1].Value, $e.Properties[0].Value, $e.Properties[5].Value, $e.Properties[4].Value), $e.TimeCreated))
                    continue
                }
                $gsid = [string]$e.Properties[4].Value
                if ($gsid -ne 'S-1-5-32-544' -and $gsid -notmatch '-(512|518|519)$') { continue }
                $member = [string]$e.Properties[0].Value
                if (-not $member -or $member -eq '-') { $member = Get-SidName ([string]$e.Properties[1].Value) }
                $found.Add(@(('sec-{0}' -f $e.RecordId), ('{0} ADDED to admin group {1}\{2} by {3}\{4}' -f $member, $e.Properties[3].Value, $e.Properties[2].Value, $e.Properties[7].Value, $e.Properties[6].Value), $e.TimeCreated))
            }
        } catch {}
    }

    if (To-Bool $tw.DefenderOff) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $DefenderChannel; Id = 5001, 5010, 5012, 5013; StartTime = $start } -MaxEvents 50 -ErrorAction Stop)) {
                $txt = switch ($e.Id) { 5001 { 'Defender real-time protection was TURNED OFF' } 5010 { 'Defender spyware scanning was TURNED OFF' } 5012 { 'Defender virus scanning was TURNED OFF' } default { 'Defender tamper protection BLOCKED a change to Defender settings' } }
                $found.Add(@(('def-{0}' -f $e.RecordId), $txt, $e.TimeCreated))
            }
        } catch {}
    }

    foreach ($f in $found) {
        if (Test-Handled $ws $f[0]) { continue }
        Add-Handled $ws $f[0]
        $msg = 'SentinelDT COVER-UP ALERT: {0} at {1}. Attackers do this to hide or prepare an attack; check the server if nobody planned it.' -f $f[1], ([datetime]$f[2]).ToString('yyyy-MM-dd HH:mm:ss')
        Write-Log ('COVER-UP    ' + $msg)
        Write-Evt 1018 $msg 'Error'
    }
}

function Invoke-Watches($cfg) {
    $now = Get-NowUtc
    $ws = Read-JsonFile $WatchStatusFile
    try { Invoke-CommandWatch $cfg $ws $now } catch { Write-Log ("ERROR       backup deletion watch: {0}" -f $_.Exception.Message) }
    try { Invoke-TrackWatch $cfg $ws $now } catch { Write-Log ("ERROR       cover-up watch: {0}" -f $_.Exception.Message) }
    try { Write-JsonFile $WatchStatusFile $ws } catch {}
}

# ===================== 7. DEFENDER =====================

function Get-DefMode($v) {
    $s = [string]$v
    if ($s -match '(?i)audit') { return 'AuditMode' }
    if ($s -match '^(?i)\s*(on|enabled?|block|true|yes)\s*$') { return 'Enabled' }
    return 'Off'
}

function Get-DefenderReport {
    $r = [pscustomobject]@{
        Installed = $false; Mode = ''; RealTime = $null; Tamper = $null; SignatureAgeDays = $null
        ControlledFolderAccess = '-'; AsrRules = '-'
        Problems = (New-Object System.Collections.Generic.List[string]); Notes = (New-Object System.Collections.Generic.List[string])
    }
    $s = $null
    try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { $r.Problems.Add('Microsoft Defender is not installed or not running'); return $r }
    $r.Installed = $true
    if ($s.PSObject.Properties['AMRunningMode']) { $r.Mode = [string]$s.AMRunningMode }
    $r.RealTime = [bool]$s.RealTimeProtectionEnabled
    if ($s.PSObject.Properties['IsTamperProtected']) { $r.Tamper = [bool]$s.IsTamperProtected }
    $r.SignatureAgeDays = [int]$s.AntivirusSignatureAge
    if ($r.Mode -match '(?i)passive|edr') {
        $r.Notes.Add(("Defender runs in {0} mode (another antivirus is the main one)" -f $r.Mode))
    } else {
        if (-not $s.AntivirusEnabled) { $r.Problems.Add('Defender antivirus is OFF') }
        if (-not $r.RealTime) { $r.Problems.Add('Real-time protection is OFF') }
        if ($r.Tamper -eq $false) { $r.Problems.Add('Tamper protection is OFF (turn it on in Windows Security or the Defender portal)') }
        if ($null -eq $r.Tamper) { $r.Notes.Add('Tamper protection status is not reported on this Windows version') }
        if ($r.SignatureAgeDays -gt 3) { $r.Problems.Add(("Virus definitions are {0} days old" -f $r.SignatureAgeDays)) }
    }
    try {
        $p = Get-MpPreference -ErrorAction Stop
        switch ([int]$p.EnableControlledFolderAccess) { 0 { $r.ControlledFolderAccess = 'Off' } 1 { $r.ControlledFolderAccess = 'On' } 2 { $r.ControlledFolderAccess = 'Audit' } default { $r.ControlledFolderAccess = [string]$p.EnableControlledFolderAccess } }
        $ids  = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { ([string]$_).ToLower() })
        $acts = @($p.AttackSurfaceReductionRules_Actions)
        $on = 0; $audit = 0
        foreach ($id in @($AsrRansomwareRules.Keys)) {
            $ix = [array]::IndexOf($ids, $id)
            if ($ix -ge 0 -and $ix -lt $acts.Count) {
                if ([int]$acts[$ix] -eq 1) { $on++ } elseif ([int]$acts[$ix] -eq 2 -or [int]$acts[$ix] -eq 6) { $audit++ }
            }
        }
        $r.AsrRules = '{0} of {1} on, {2} in audit' -f $on, $AsrRansomwareRules.Count, $audit
    } catch {}
    return $r
}

function Set-DefenderOptions($cfg) {
    $d = $cfg.Defender
    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) { return }
    if (To-Bool $d.TurnOnRealTime) {
        try {
            $s = Get-MpComputerStatus -ErrorAction Stop
            $mode = ''
            if ($s.PSObject.Properties['AMRunningMode']) { $mode = [string]$s.AMRunningMode }
            if (-not $s.RealTimeProtectionEnabled -and $mode -notmatch '(?i)passive|edr') {
                Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                Write-Log 'DEFENDER    real-time protection turned ON'
            }
        } catch { Write-Log ("DEFENDER    could not turn on real-time protection: {0}" -f $_.Exception.Message) }
    }
    $cfa = Get-DefMode $d.ControlledFolderAccess
    if ($cfa -ne 'Off') {
        try {
            Set-MpPreference -EnableControlledFolderAccess $cfa -ErrorAction Stop
            foreach ($f in @(To-List $d.ControlledFolders)) {
                if (Test-Path -LiteralPath $f) { Add-MpPreference -ControlledFolderAccessProtectedFolders $f -ErrorAction Stop }
                else { Write-Log ("DEFENDER    controlled folder not found: {0}" -f $f) }
            }
            Write-Log ("DEFENDER    Controlled Folder Access set to {0}" -f $cfa)
        } catch { Write-Log ("DEFENDER    could not set Controlled Folder Access: {0}" -f $_.Exception.Message) }
    }
    $asr = Get-DefMode $d.RansomwareAsrRules
    if ($asr -ne 'Off') {
        foreach ($id in @($AsrRansomwareRules.Keys)) {
            try { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $asr -ErrorAction Stop }
            catch { Write-Log ("DEFENDER    ASR rule '{0}' not set: {1}" -f $AsrRansomwareRules[$id], $_.Exception.Message) }
        }
        Write-Log ("DEFENDER    anti-ransomware ASR rules set to {0}" -f $asr)
    }
}

function Invoke-DefenderCheck($cfg, [bool]$now) {
    if (-not (To-Bool $cfg.Defender.Check)) { return $null }
    $ds = Read-JsonFile $DefenderStatusFile
    $t = Get-NowUtc
    $cfgText = ConvertTo-PrettyJson $cfg.Defender
    $last = From-Iso ([string]$ds.LastCheck)
    $cfgChanged = ([string]$ds.ConfigText -ne $cfgText)
    if (-not $now -and -not $cfgChanged -and $null -ne $last -and ($t - $last).TotalMinutes -lt 60) { return $null }

    if ($cfgChanged -or $now) { Set-DefenderOptions $cfg }
    $rep = Get-DefenderReport
    $problems = ($rep.Problems -join '; ')
    if ($problems) {
        $lastAlert = From-Iso ([string]$ds.LastAlert)
        if ($problems -ne [string]$ds.Problems -or $null -eq $lastAlert -or ($t - $lastAlert).TotalHours -ge 24) {
            Write-Log ("DEFENDER    PROBLEM: {0}" -f $problems)
            Write-Evt 1008 ("SentinelDT DEFENDER PROBLEM: {0}" -f $problems) 'Warning'
            $ds.LastAlert = To-Iso $t
        }
    } elseif ([string]$ds.Problems -or -not $ds.LastCheck) {
        $msg = 'SentinelDT DEFENDER OK: real-time {0}, tamper {1}, definitions {2} day(s) old' -f $rep.RealTime, $rep.Tamper, $rep.SignatureAgeDays
        Write-Log ('DEFENDER    ' + $msg)
        Write-Evt 1009 $msg 'Information'
    }
    $ds.LastCheck = To-Iso $t
    $ds.ConfigText = $cfgText
    $ds.Problems = $problems
    try { Write-JsonFile $DefenderStatusFile $ds } catch {}
    return $rep
}

function Show-DefenderReport($rep) {
    if (-not $rep) { $rep = Get-DefenderReport }
    if (-not $rep.Installed) { Write-Host 'Defender  : NOT installed or not running' -ForegroundColor Red; return }
    Write-Host ("Defender  : real-time {0}, tamper {1}, definitions {2} day(s) old, controlled folders {3}, ransomware ASR rules {4}" -f `
        (OnOff $rep.RealTime), (OnOff $rep.Tamper), $rep.SignatureAgeDays, $rep.ControlledFolderAccess, $rep.AsrRules)
    foreach ($p in $rep.Problems) { Write-Host ("  PROBLEM: {0}" -f $p) -ForegroundColor Red }
    foreach ($n in $rep.Notes) { Write-Host ("  note: {0}" -f $n) -ForegroundColor DarkGray }
}

function OnOff($v) { if ($null -eq $v) { return '?' }; if ($v) { return 'ON' } else { return 'OFF' } }

# ===================== 8. SELF-PROTECTION =====================

function Set-ProtectedFolder([string]$path) {
    New-Item -ItemType Directory -Force -Path $path | Out-Null
    & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    try { $d = Get-Item -LiteralPath $path -Force; $d.Attributes = $d.Attributes -bor [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System } catch {}
}

function Get-Sha256([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { return '' } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
}

function Test-JsonFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    try { $null = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path)); return $true } catch { return $false }
}

# copy the installed script (and good config/state) into the protected folder and record its checksum
function Save-Backup {
    Set-ProtectedFolder $BackupDir
    Copy-Item -Force -LiteralPath $ScriptPath -Destination $BackupScript
    if (Test-JsonFile $ConfigFile) { Copy-Item -Force -LiteralPath $ConfigFile -Destination $BackupConfig }
    if (Test-JsonFile $StateFile) { Copy-Item -Force -LiteralPath $StateFile -Destination $BackupState }
    Write-JsonFile $ChecksumFile ([ordered]@{ Version = $Version; Script = (Get-Sha256 $BackupScript); Saved = (To-Iso (Get-NowUtc)) })
}

function Set-AuditPolicies {
    # failed and successful logons, file access (bait files), process start (backup deletion), account and group changes
    & auditpol.exe /set /subcategory:$AuditLogon /success:enable /failure:enable | Out-Null
    & auditpol.exe /set /subcategory:$AuditFileSystem /success:enable | Out-Null
    & auditpol.exe /set /subcategory:$AuditProcess /success:enable | Out-Null
    & auditpol.exe /set /subcategory:$AuditUserMgmt /success:enable | Out-Null
    & auditpol.exe /set /subcategory:$AuditGroupMgmt /success:enable | Out-Null
    try {
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
        New-Item -Path $k -Force -ErrorAction SilentlyContinue | Out-Null
        New-ItemProperty -Path $k -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null
    } catch {}
}

function Get-TaskXml([string]$desc, [string]$triggers, [string]$arguments, [string]$limit, [string]$extra, [string]$file = '') {
    if (-not $file) { $file = $ScriptPath }
    $trig = ''
    if ($triggers) { $trig = "<Triggers>$triggers</Triggers>" }
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>$([System.Security.SecurityElement]::Escape($desc))</Description></RegistrationInfo>
  $trig
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>$limit</ExecutionTimeLimit>
    <Priority>7</Priority>
    $extra
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "$([System.Security.SecurityElement]::Escape($file))" $arguments</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

function Test-ChannelExists([string]$name) {
    try { [void](Get-WinEvent -ListLog $name -ErrorAction Stop); return $true } catch { return $false }
}

function Get-TaskDefs {
    # main task: on every failed login + every 5 min + at boot
    $q = '<QueryList>' +
         '<Query Id="0" Path="Security"><Select Path="Security">*[System[EventID=4625]]</Select></Query>' +
         '<Query Id="1" Path="Application"><Select Path="Application">*[System[EventID=18456]]</Select></Query>'
    $rdpOk = Test-ChannelExists $RdpChannel
    if ($rdpOk) { $q += '<Query Id="2" Path="' + $RdpChannel + '"><Select Path="' + $RdpChannel + '">*[System[EventID=140]]</Select></Query>' }
    $q += '</QueryList>'
    $subEsc = [System.Security.SecurityElement]::Escape($q)
    $mainTrig = "<EventTrigger><Enabled>true</Enabled><Subscription>$subEsc</Subscription></EventTrigger>" +
                '<TimeTrigger><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>' +
                '<BootTrigger><Enabled>true</Enabled><Delay>PT1M</Delay></BootTrigger>'
    $restart = '<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>'
    $repTrig = '<TimeTrigger><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2026-01-01T00:02:30</StartBoundary><Enabled>true</Enabled></TimeTrigger>' +
               '<BootTrigger><Enabled>true</Enabled><Delay>PT3M</Delay></BootTrigger>'
    return [ordered]@{
        $TaskName   = (Get-TaskXml 'SentinelDT - bans IPs after failed logins and watches for attacks' $mainTrig '-Run -Scheduled' 'PT10M' '')
        $GeoTask    = (Get-TaskXml 'SentinelDT - rebuilds geo-block firewall rules' '' '-GeoUpdate -Scheduled' 'PT1H' '')
        $GuardTask  = (Get-TaskXml 'SentinelDT - ransomware guard (bait files, file changes, SQL Server)' '<BootTrigger><Enabled>true</Enabled><Delay>PT2M</Delay></BootTrigger>' '-Guard -Scheduled' 'PT0S' $restart)
        $RepairTask = (Get-TaskXml 'SentinelDT - self-repair, runs from the protected backup copy' $repTrig '-Repair -Scheduled' 'PT10M' '' $BackupScript)
        RdpOk       = $rdpOk
    }
}

function Register-SentinelDTTasks {
    $defs = Get-TaskDefs
    foreach ($n in @($TaskName, $GeoTask, $GuardTask, $RepairTask)) {
        Register-ScheduledTask -TaskName $n -Force -Xml $defs[$n] | Out-Null
    }
    return [bool]$defs.RdpOk
}

function Get-RepairLock {
    $m = New-Object System.Threading.Mutex($false, $RepairMutex)
    $got = $false
    try { $got = $m.WaitOne(120000) } catch [System.Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { $m.Dispose(); return $null }
    return $m
}

# puts back what is missing or changed; returns a list of what was fixed
function Invoke-RepairCore($cfg) {
    $fixed = @()
    $sums = Read-JsonFile $ChecksumFile
    $good = [string]$sums.Script
    if (-not $good) { return $fixed }   # not installed (or the backup folder is gone and cannot be trusted)

    # 1. script: the installed copy and the backup copy must match the recorded checksum
    $bakOk = ((Get-Sha256 $BackupScript) -eq $good)
    $mainOk = ((Get-Sha256 $ScriptPath) -eq $good)
    if (-not $bakOk -and -not $mainOk) { throw 'both the script and its backup copy are missing or changed; run sentineldt.ps1 -Install again' }
    if (-not (Test-Path -LiteralPath $Dir)) {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
        $fixed += "folder $Dir"
    }
    if (-not $mainOk) { Copy-Item -Force -LiteralPath $BackupScript -Destination $ScriptPath; $fixed += 'script sentineldt.ps1' }
    if (-not $bakOk) { Set-ProtectedFolder $BackupDir; Copy-Item -Force -LiteralPath $ScriptPath -Destination $BackupScript; $fixed += 'backup copy of the script' }

    # 2. config.json and state.json: keep the backup fresh while they are good, put them back when not
    if (Test-JsonFile $ConfigFile) {
        if ((Get-Sha256 $ConfigFile) -ne (Get-Sha256 $BackupConfig)) { Copy-Item -Force -LiteralPath $ConfigFile -Destination $BackupConfig }
    } elseif (Test-JsonFile $BackupConfig) {
        if (Test-Path -LiteralPath $ConfigFile) { Copy-Item -Force -LiteralPath $ConfigFile -Destination ($ConfigFile + '.broken') -ErrorAction SilentlyContinue }
        Copy-Item -Force -LiteralPath $BackupConfig -Destination $ConfigFile
        $fixed += 'config.json (last good copy)'
    }
    if (Test-JsonFile $StateFile) {
        if ((Get-Sha256 $StateFile) -ne (Get-Sha256 $BackupState)) { Copy-Item -Force -LiteralPath $StateFile -Destination $BackupState }
    } elseif (Test-JsonFile $BackupState) {
        Copy-Item -Force -LiteralPath $BackupState -Destination $StateFile
        $fixed += 'state.json (bans)'
    }

    # 3. event log source and scheduled tasks
    if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) { New-EventLog -LogName Application -Source $EventSource; $fixed += 'event log source' }
    $defs = Get-TaskDefs
    foreach ($n in @($TaskName, $GeoTask, $GuardTask, $RepairTask)) {
        $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
        $bad = (-not $t) -or ($t.State -eq 'Disabled')
        if (-not $bad) {
            $a = @($t.Actions)[0]
            $want = $ScriptPath
            if ($n -eq $RepairTask) { $want = $BackupScript }
            if (-not $a -or ([string]$a.Arguments) -notlike ('*"' + $want + '"*')) { $bad = $true }
        }
        if ($bad) { Register-ScheduledTask -TaskName $n -Force -Xml $defs[$n] | Out-Null; $fixed += "task $n" }
    }
    if ((To-Bool $cfg.RansomwareGuard.Enabled)) {
        $gt = Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
        if ($gt -and $gt.State -ne 'Running') { Start-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue }
    }
    return $fixed
}

function Invoke-Repair([bool]$interactive) {
    $cfg = Get-Config
    if (-not $interactive -and -not (To-Bool $cfg.SelfProtect.Enabled)) { return }
    $lock = Get-RepairLock
    if (-not $lock) { return }
    try {
        $fixed = @(Invoke-RepairCore $cfg)
        if ($fixed.Count) {
            $msg = 'SentinelDT SELF-REPAIR put back: {0}. Something deleted or changed SentinelDT files or tasks; check who did it.' -f ($fixed -join ', ')
            Write-Log ('REPAIR      ' + $msg)
            Write-Evt 1011 $msg 'Error'
        }
        $st = Read-JsonFile $HeartbeatFile
        $st.LastRepair = To-Iso (Get-NowUtc)
        try { Write-JsonFile $HeartbeatFile $st } catch {}
        if ($interactive) {
            if ($fixed.Count) { Write-Host ('Self-repair put back: ' + ($fixed -join ', ')) -ForegroundColor Yellow } else { Write-Host 'Self-repair: everything is in place.' -ForegroundColor Green }
        }
    } catch {
        $msg = 'SentinelDT SELF-REPAIR FAILED: {0}' -f $_.Exception.Message
        Write-Log ('REPAIR      ' + $msg)
        Write-Evt 1013 $msg 'Error'
        if ($interactive) { Write-Host $msg -ForegroundColor Red }
    } finally { $lock.ReleaseMutex(); $lock.Dispose() }
}

function Write-Heartbeat($cfg) {
    $sp = $cfg.SelfProtect
    if (-not (To-Bool $sp.Heartbeat)) { return }
    $mins = [math]::Max(1, (To-Int $sp.HeartbeatMinutes 5))
    $st = Read-JsonFile $HeartbeatFile
    $now = Get-NowUtc
    $last = From-Iso ([string]$st.LastHeartbeat)
    if ($null -ne $last -and $last -gt $now.AddSeconds(-($mins * 60 - 30))) { return }
    $h = Load-State
    $active = @($h.Values | Where-Object { Test-Banned $_ $now }).Count
    $guard = 'off'
    if (To-Bool $cfg.RansomwareGuard.Enabled) {
        $gt = Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
        $guard = 'task missing'
        if ($gt) { $guard = [string]$gt.State }
    }
    Write-Evt 1012 ('SentinelDT heartbeat: running v{0}, {1} IP(s) banned, ransomware guard {2}, geo-block {3}' -f $Version, $active, $guard, (OnOff (To-Bool $cfg.GeoBlock.Enabled))) 'Information'
    $st.LastHeartbeat = To-Iso $now
    $st.Version = $Version
    try { Write-JsonFile $HeartbeatFile $st } catch {}
}

# ===================== whitelist commands =====================

function Add-WhitelistEntry([string]$entry) {
    $norm = Format-WhitelistEntry $entry
    $range = $null
    if ($norm) { $range = Get-IpRange $norm }
    if (-not $range) { return $null }
    Invoke-WithLock {
        $cfg = Get-Config
        $wl = @(To-List $cfg.Whitelist)
        if ($wl -notcontains $norm) { $cfg.Whitelist = @($wl + $norm); Save-Config $cfg }
        Write-Log ("WHITELIST+  {0}" -f $norm)
        Write-Evt 1004 ("SentinelDT WHITELIST ADD {0}" -f $norm) 'Information'
        $h = Load-State
        $now = Get-NowUtc
        $changed = $false
        foreach ($e in @($h.Values)) {
            if ((Test-Banned $e $now) -and (Test-InRanges $e.Ip @($range))) { if (Do-Unban $h $e.Ip 'whitelisted') { $changed = $true } }
        }
        if ($changed) { Save-State $h; Sync-Firewall $h }
    }
    return $norm
}

function Request-GeoRefresh {
    $cfg = Get-Config
    if (To-Bool $cfg.GeoBlock.Enabled) {
        Start-ScheduledTask -TaskName $GeoTask -ErrorAction SilentlyContinue
        Write-Host 'Geo-block rules are being rebuilt in the background (about a minute).'
    }
}

# ===================== main actions =====================

function Invoke-Run {
    $cfg = Get-Config
    Invoke-WithLock { Invoke-LoginBan $cfg }
    try { Invoke-Watches $cfg } catch { Write-Log ("ERROR       watches: {0}" -f $_.Exception.Message) }
    try { Invoke-LoginAlert $cfg } catch { Write-Log ("ERROR       login alert: {0}" -f $_.Exception.Message) }
    try { Invoke-GeoCheck $cfg } catch { Write-Log ("ERROR       geo check: {0}" -f $_.Exception.Message) }
    try { Invoke-GuardCheck $cfg } catch { Write-Log ("ERROR       guard check: {0}" -f $_.Exception.Message) }
    try { [void](Invoke-DefenderCheck $cfg $false) } catch { Write-Log ("ERROR       Defender check: {0}" -f $_.Exception.Message) }
    if (To-Bool $cfg.SelfProtect.Enabled) {
        # the repair task does this too; this covers a deleted repair task
        $hb = Read-JsonFile $HeartbeatFile
        $lr = From-Iso ([string]$hb.LastRepair)
        if ($null -eq $lr -or $lr -lt (Get-NowUtc).AddMinutes(-4)) { try { Invoke-Repair $false } catch {} }
    }
    try { Write-Heartbeat $cfg } catch { Write-Log ("ERROR       heartbeat: {0}" -f $_.Exception.Message) }
}

function Show-AdminIpHint($cfg) {
    $wl = Get-WhitelistRanges $cfg
    foreach ($c in @(Get-AdminConnections)) {
        if (Test-InRanges $c.Ip $wl) {
            Write-Host ("  Your connection {0} (port {1}) is whitelisted." -f $c.Ip, $c.Port) -ForegroundColor Green
        } else {
            Write-Host ("  Your connection {0} (port {1}) is NOT whitelisted. Before turning on geo-blocking run:" -f $c.Ip, $c.Port) -ForegroundColor Yellow
            Write-Host ("    {0} -Whitelist {1}" -f $ScriptPath, $c.Ip) -ForegroundColor Yellow
        }
    }
}

function Invoke-Install {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $lock = Get-RepairLock
    try {
        # an older guard may still run with its old lock name: stop it before anything else
        Stop-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue

        # folder + locked-down permissions (only SYSTEM and Administrators)
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        $src = $PSCommandPath
        if ($src -and ((Resolve-Path $src).Path -ne $ScriptPath)) { Copy-Item -Force $src $ScriptPath }
        if (-not (Test-Path $ScriptPath)) { Write-Host "Could not place script at $ScriptPath" -ForegroundColor Red; return }
        & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null

        # event log source for monitoring tools
        if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
            New-EventLog -LogName Application -Source $EventSource
        }

        # config.json: keep existing values, add new settings, move a v1 whitelist.txt in
        $cfg = Get-Config
        $wl = @(To-List $cfg.Whitelist)
        if (Test-Path $WhitelistFile) {
            foreach ($line in Get-Content $WhitelistFile) {
                $t = ($line -split '#')[0].Trim()
                $n = $null
                if ($t) { $n = Format-WhitelistEntry $t }
                if ($n -and $wl -notcontains $n) { $wl += $n }
            }
            $old = $WhitelistFile + '.migrated'
            Remove-Item -Force $old -ErrorAction SilentlyContinue
            Rename-Item -Path $WhitelistFile -NewName ([IO.Path]::GetFileName($old))
            Write-Host 'Moved whitelist.txt entries into config.json.'
        }
        $cfg.Whitelist = @($wl)
        Save-Config $cfg
        if (-not (Test-Path $StateFile)) { Set-Content -Path $StateFile -Value '[]' -Encoding UTF8 }
        & icacls.exe "$Dir\*" /reset /T /Q | Out-Null

        # auditing for logons, bait files, started programs and account changes; RDP event 140 log on
        Set-AuditPolicies
        & wevtutil.exe sl $RdpChannel /e:true 2>$null | Out-Null

        # protected copy first (the repair task runs from it), then the tasks
        Save-Backup
        $rdpOk = Register-SentinelDTTasks
    } finally {
        if ($lock) { $lock.ReleaseMutex(); $lock.Dispose() }
    }

    Write-Log ("INSTALL     SentinelDT v{0} installed / updated" -f $Version)
    Write-Evt 1004 ("SentinelDT v{0} installed / updated" -f $Version) 'Information'

    # first run now (catches anyone attacking right now) and start the watches
    Invoke-WithLock { Invoke-LoginBan $cfg }
    try { Invoke-Watches $cfg } catch {}
    try { Invoke-LoginAlert $cfg } catch {}
    try { Write-Heartbeat $cfg } catch {}
    $rep = $null
    try { $rep = Invoke-DefenderCheck $cfg $true } catch {}

    $lb = $cfg.LoginBan; $gb = $cfg.GeoBlock; $rg = $cfg.RansomwareGuard
    Write-Host ''
    Write-Host ("SentinelDT v{0} installed." -f $Version) -ForegroundColor Green
    $srcs = @()
    if (To-Bool $lb.WatchWindowsLogons) { $srcs += 'Windows' }
    if (To-Bool $lb.WatchRdp) { if ($rdpOk) { $srcs += 'RDP (event 140)' } else { $srcs += 'RDP (event 140 log not found on this server)' } }
    if (To-Bool $lb.WatchSqlServer) { $srcs += 'SQL Server' }
    if (To-Bool $lb.WatchFtp) { $srcs += 'FTP' }
    if (To-Bool $lb.WatchIisBasicAuth) { $srcs += 'IIS' }
    if (To-Bool $lb.WatchMySql) { $srcs += 'MySQL' }
    if (To-Bool $lb.WatchWinRm) { $srcs += 'WinRM' }
    if (To-Bool $lb.Enabled) {
        Write-Host ("  Login bans : ON  - {0} fails in {1} min = {2}h ban; {3} bans = permanent; watching {4}" -f $lb.Threshold, $lb.WindowMinutes, $lb.BanHours, $lb.PermanentAfterBans, ($srcs -join ', '))
        if (To-Bool $lb.SprayDetect) { Write-Host ("               password spray: one user name from {0} IPs in {1} min" -f $lb.SprayDistinctIps, $lb.SprayWindowMinutes) }
    } else { Write-Host '  Login bans : OFF' -ForegroundColor Yellow }
    if (@(To-List $cfg.Whitelist).Count) {
        Write-Host ("  Whitelist  : {0}" -f ((To-List $cfg.Whitelist) -join ', '))
    } else {
        Write-Host ("  Whitelist  : empty - add the IPs you manage this server from: {0} -Whitelist YOUR.IP" -f $ScriptPath) -ForegroundColor Yellow
    }
    Write-Host ("  New logins : {0} (event 1016 for an RDP login from a new IP)" -f (OnOff (To-Bool $cfg.LoginAlert.Enabled)))

    if (To-Bool $gb.Enabled) {
        Write-Host ("  Geo-block  : ON  - {0} {1}" -f (Get-GeoMode $gb), ((To-List $gb.Countries) -join ', '))
        Write-Host ''
        Write-Host '  GEO-BLOCK WARNING: connections from blocked countries will be dropped.' -ForegroundColor Yellow
        Write-Host '  Make sure every IP you manage this server from is in the whitelist.' -ForegroundColor Yellow
        Show-AdminIpHint $cfg
        Write-Host ''
        Invoke-GeoUpdate $true ([bool]$Force)
    } else {
        Write-Host '  Geo-block  : OFF - to turn on, whitelist your own IP, then set GeoBlock.Enabled = true in config.json'
        Show-AdminIpHint $cfg
    }

    if (To-Bool $rg.Enabled) {
        $fl = @(Get-GuardFolders $cfg)
        Write-Host ("  Ransomware : ON  - watching {0} folder(s): {1}" -f $fl.Count, ($fl -join ', '))
        if (To-Bool $rg.AlertOnly) { Write-Host '               AlertOnly = true: attacks are logged, nothing is blocked' -ForegroundColor Yellow }
        Start-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
    } else {
        Write-Host '  Ransomware : OFF - to turn on, set RansomwareGuard.Enabled = true in config.json (try AlertOnly = true for the first week)'
    }
    Write-Host ("  Backup deletion watch: {0} ({1}); cover-up watch: {2}" -f (OnOff (To-Bool $cfg.CommandWatch.Enabled)), $cfg.CommandWatch.Action, (OnOff (To-Bool $cfg.TrackWatch.Enabled)))
    Write-Host ("  Self-protection: {0}, protected copy in {1}, heartbeat event 1012 every {2} min" -f (OnOff (To-Bool $cfg.SelfProtect.Enabled)), $BackupDir, $cfg.SelfProtect.HeartbeatMinutes)

    if (To-Bool $cfg.Defender.Check) { Show-DefenderReport $rep } else { Write-Host '  Defender   : check OFF' }
    Write-Host  "  Settings   : $ConfigFile  (changes apply within 5 minutes)"
    Write-Host  "  Check      : $ScriptPath -Status"

}

function Invoke-Uninstall {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $lock = Get-RepairLock
    try {
        # the repair task goes first, so it cannot put the others back
        Unregister-ScheduledTask -TaskName $RepairTask -Confirm:$false -ErrorAction SilentlyContinue
        Stop-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
        foreach ($t in @($TaskName, $GuardTask, $GeoTask)) { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $BackupDir) { Remove-Item -LiteralPath $BackupDir -Recurse -Force -ErrorAction SilentlyContinue }
    } finally {
        if ($lock) { $lock.ReleaseMutex(); $lock.Dispose() }
    }
    foreach ($g in @($RuleGroup, $GeoGroup, $RwGroup)) { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue }
    $cfg = Get-Config
    $removed = 0
    foreach ($p in @(Get-CanaryPaths $cfg (Get-GuardFolders $cfg))) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; $removed++ }
    }
    Write-Log ("UNINSTALL   tasks, protected copy, firewall rules and {0} bait file(s) removed (data kept)" -f $removed)
    Write-Evt 1004 'SentinelDT uninstalled' 'Information'
    Write-Host "SentinelDT removed. All bans and geo-blocks lifted, $removed bait file(s) deleted." -ForegroundColor Yellow
    Write-Host "Data kept in $Dir (delete the folder to remove completely). Accounts disabled by the guard, audit settings and Defender settings were not changed." -ForegroundColor Yellow
}

function Invoke-Status {
    $cfg = Get-Config
    $now = Get-NowUtc
    $h = Load-State
    $active = @($h.Values | Where-Object { Test-Banned $_ $now } | Sort-Object Permanent, Ip)
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $lb = $cfg.LoginBan

    Write-Host ''
    Write-Host ("SentinelDT v{0}   task: {1}" -f $Version, $(if ($task) { $task.State } else { 'NOT INSTALLED' }))
    if (To-Bool $lb.Enabled) {
        $priv = 'not banned'
        if (To-Bool $lb.IncludePrivateIps) { $priv = 'banned too' }
        Write-Host ("Login bans: ON  {0} fails/{1} min, {2}h ban, permanent after {3} bans (private IPs {4})" -f $lb.Threshold, $lb.WindowMinutes, $lb.BanHours, $lb.PermanentAfterBans, $priv)
    } else { Write-Host 'Login bans: OFF' -ForegroundColor Yellow }
    Write-Host ("Banned now: {0}  (permanent: {1}, temporary: {2})" -f $active.Count, @($active | Where-Object { $_.Permanent }).Count, @($active | Where-Object { -not $_.Permanent }).Count)
    if ($active.Count) {
        $active | Select-Object Ip,
            @{ n = 'Type';  e = { if ($_.Permanent) { 'PERMANENT' } else { 'temporary' } } },
            @{ n = 'Until'; e = { if ($_.Permanent) { '-' } else { Format-Local $_.BannedUntil } } },
            BanCount, LastUser, Source | Format-Table -AutoSize | Out-String | Write-Host
    }
    Write-Host ("Whitelist : {0}" -f ((To-List $cfg.Whitelist) -join ', '))
    Show-AdminIpHint $cfg

    # geo
    $gb = $cfg.GeoBlock
    $gs = Read-JsonFile $GeoStatusFile
    $geoRules = @(Get-NetFirewallRule -Group $GeoGroup -ErrorAction SilentlyContinue).Count
    if (To-Bool $gb.Enabled) {
        Write-Host ("Geo-block : ON  {0} {1}, {2} firewall rule(s), {3} blocked ranges, last built {4}, database {5}" -f `
            (Get-GeoMode $gb), ((To-List $gb.Countries) -join ','), $geoRules, $gs.Entries, (Format-Local ([string]$gs.BuiltAt)), (Format-Local ([string]$gs.DbDate)))
        if ($gs.Result -and $gs.Result -ne 'Applied') { Write-Host ("  last result: {0}" -f $gs.Result) -ForegroundColor Red }
    } else {
        Write-Host ("Geo-block : OFF{0}" -f $(if ($geoRules) { " (but $geoRules old rule(s) still present; they are removed on the next run)" } else { '' }))
    }

    # guard
    $rg = $cfg.RansomwareGuard
    $gt = Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
    $gst = Read-JsonFile $GuardStatusFile
    if (To-Bool $rg.Enabled) {
        $state = 'task missing - run -Install'
        if ($gt) { $state = [string]$gt.State }
        $mode = 'blocks attacks'
        if (To-Bool $rg.AlertOnly) { $mode = 'ALERT ONLY' }
        Write-Host ("Ransomware: ON  guard {0}, {1}, {2} folder(s), {3} bait file(s)" -f $state, $mode, @(To-List $gst.Folders).Count, $gst.Canaries)
        foreach ($f in @($gst.Folders)) { if ($f) { Write-Host ("  watching {0}" -f $f) } }
        if ($gst.LastAlert) { Write-Host ("  last alert {0}: {1}" -f (Format-Local ([string]$gst.LastAlert)), $gst.LastAlertText) -ForegroundColor Red }
        $rw = @(Get-NetFirewallRule -Group $RwGroup -ErrorAction SilentlyContinue).Count
        if ($rw) { Write-Host ("  {0} IP(s) blocked by the guard (see table above, Source = Ransomware)" -f $rw) -ForegroundColor Red }
    } else {
        Write-Host 'Ransomware: OFF'
    }

    # watches and self-protection
    Write-Host ("Logins    : spray check {0}, new-IP alerts {1}, extra sources: FTP {2}, IIS {3}, MySQL {4}, WinRM {5}" -f `
        (OnOff (To-Bool $lb.SprayDetect)), (OnOff (To-Bool $cfg.LoginAlert.Enabled)), (OnOff (To-Bool $lb.WatchFtp)), (OnOff (To-Bool $lb.WatchIisBasicAuth)), (OnOff (To-Bool $lb.WatchMySql)), (OnOff (To-Bool $lb.WatchWinRm)))
    Write-Host ("Watches   : backup deletion {0} ({1}), cover-up {2}" -f (OnOff (To-Bool $cfg.CommandWatch.Enabled)), $cfg.CommandWatch.Action, (OnOff (To-Bool $cfg.TrackWatch.Enabled)))
    $hb = Read-JsonFile $HeartbeatFile
    $rt = Get-ScheduledTask -TaskName $RepairTask -ErrorAction SilentlyContinue
    Write-Host ("Self-prot.: {0}, repair task {1}, last repair check {2}, last heartbeat {3}" -f (OnOff (To-Bool $cfg.SelfProtect.Enabled)), $(if ($rt) { $rt.State } else { 'MISSING' }), (Format-Local ([string]$hb.LastRepair)), (Format-Local ([string]$hb.LastHeartbeat)))
    if (To-Bool $rg.Enabled) {
        $slowTxt = @(Get-SlowWindows $rg | ForEach-Object { '{0}/{1}min' -f $_.Files, $_.Minutes }) -join ', '
        Write-Host ("  guard checks: slow windows {0}; file type check {1}; ransomware signs {2}; SQL service watch {3} ({4}); whitelisted IPs {5}" -f `
            $slowTxt, (OnOff (To-Bool $rg.FileTypeCheck)), (OnOff (To-Bool $rg.RansomSigns)), (OnOff (To-Bool $rg.SqlServiceWatch)), $rg.SqlServiceStopAction, $(if (To-Bool $rg.WhitelistExempt) { 'exempt' } else { 'NOT exempt' }))
    }

    # defender
    if (To-Bool $cfg.Defender.Check) { Show-DefenderReport $null } else { Write-Host 'Defender  : check OFF' }

    if (Test-Path $LogFile) {
        Write-Host ''
        Write-Host 'Last 10 log lines:'
        Get-Content $LogFile -Tail 10 | ForEach-Object { Write-Host "  $_" }
    }
}

# ---------------- dispatcher ----------------

if ($Install)   { Invoke-Install; return }
if ($Uninstall) { Invoke-Uninstall; return }
if ($Run)       { Invoke-Run; return }
if ($Guard)     { Invoke-Guard; return }
if ($Repair)    { Invoke-Repair $true; return }

if ($GeoUpdate) {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    Invoke-GeoUpdate (-not $Scheduled) ([bool]$Force)
    return
}

if ($Defender) {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $cfg = Get-Config
    $rep = Invoke-DefenderCheck $cfg $true
    Show-DefenderReport $rep
    return
}

if ($Unban) {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $ip = Normalize-Ip $Unban
    if (-not $ip) { Write-Host "Not a valid IP: $Unban" -ForegroundColor Red; return }
    Invoke-WithLock {
        $h = Load-State
        $wasRw = ($h[$ip] -and $h[$ip].Source -eq 'Ransomware')
        if (Do-Unban $h $ip 'manual') {
            Save-State $h; Sync-Firewall $h
            Write-Host "$ip unbanned and its ban history reset." -ForegroundColor Green
            if ($wasRw) { Write-Host 'This IP was blocked by the ransomware guard. If its user account was disabled, enable it again by hand.' -ForegroundColor Yellow }
        } else {
            Remove-NetFirewallRule -Name (Get-RwRuleName $ip) -ErrorAction SilentlyContinue
            Write-Host "$ip is not in the ban list." -ForegroundColor Yellow
        }
    }
    return
}

if ($Whitelist) {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $n = Add-WhitelistEntry $Whitelist
    if (-not $n) { Write-Host "Not a valid IP or range: $Whitelist" -ForegroundColor Red; return }
    Write-Host "$n added to whitelist." -ForegroundColor Green
    Request-GeoRefresh
    return
}

if ($RemoveWhitelist) {
    if (-not (Test-Admin)) { Write-Host 'Run PowerShell as Administrator.' -ForegroundColor Red; return }
    $n = Format-WhitelistEntry $RemoveWhitelist
    if (-not $n) { Write-Host "Not a valid IP or range: $RemoveWhitelist" -ForegroundColor Red; return }
    $res = @{ Found = $false }
    Invoke-WithLock {
        $cfg = Get-Config
        $wl = @(To-List $cfg.Whitelist)
        if ($wl -contains $n) {
            $cfg.Whitelist = @($wl | Where-Object { $_ -ne $n })
            Save-Config $cfg
            Write-Log ("WHITELIST-  {0}" -f $n)
            Write-Evt 1004 ("SentinelDT WHITELIST REMOVE {0}" -f $n) 'Information'
            $res.Found = $true
        }
    }
    if ($res.Found) {
        Write-Host "$n removed from whitelist." -ForegroundColor Green
        Request-GeoRefresh
    } else {
        Write-Host "$n is not in the whitelist." -ForegroundColor Yellow
    }
    return
}

Invoke-Status
