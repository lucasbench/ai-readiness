<#
.SYNOPSIS
    Read-only security and AI check of THIS Windows PC. Writes a Markdown report (and JSON with -Json).

.DESCRIPTION
    Looks at what this computer exposes and how it is protected: listening
    ports, firewall, Remote Desktop, file sharing, updates, antivirus, disk
    encryption and admin accounts.

    It only READS settings. It changes nothing, installs nothing, scans no
    other computer and sends nothing anywhere. The report stays on this PC
    until you decide to share it. Read it first.

    By default the report hides this computer's name, user names and account
    names (they show as THIS-PC, user, account-1 ...). Use -ShowNames to keep
    them.

    Some checks (disk encryption, Secure Boot, Windows Recall) need an
    administrator PowerShell; without it they may show UNKNOWN.

    With -Json it also writes the same results as JSON next to the report,
    for the AI Readiness report (python -m aiready devices ...). The JSON
    names the PC by -Label, or by a short code made from this PC's Windows
    install id (PC-1a2b3c) so the same PC keeps the same code next month.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-MyPC.ps1
    Writes pc-check-<date>.md in the current folder.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-MyPC.ps1 -Json -Label "Front desk"
    Also writes pc-check-<date>.json for the AI Readiness report.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-MyPC.ps1 -Out C:\Temp\check.md -ShowNames
#>
[CmdletBinding()]
param(
    [string]$Out = (Join-Path (Get-Location) ("pc-check-{0}.md" -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [switch]$ShowNames,
    [switch]$Json,
    [string]$Label = ''
)

$Version = '0.2'
$ErrorActionPreference = 'Stop'
$rows = New-Object System.Collections.Generic.List[object]
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# --- redaction: computer, user and account names become neutral labels ---
$script:aliases = @{}
function Hide([string]$name, [string]$kind) {
    if ($ShowNames -or [string]::IsNullOrEmpty($name)) { return $name }
    $key = $name.ToLowerInvariant()
    if (-not $script:aliases.ContainsKey($key)) {
        $n = ($script:aliases.Values | Where-Object { $_ -like "$kind-*" }).Count + 1
        $script:aliases[$key] = "$kind-$n"
    }
    return $script:aliases[$key]
}
$pcName = $env:COMPUTERNAME
$userName = $env:USERNAME
function Scrub([string]$text) {
    if ($ShowNames -or [string]::IsNullOrEmpty($text)) { return $text }
    $t = $text
    if ($pcName) { $t = $t -ireplace [regex]::Escape($pcName), 'THIS-PC' }
    if ($userName) { $t = $t -ireplace [regex]::Escape($userName), 'user' }
    return $t
}

# --- one finding per row: area, check, what was found, status ---
function Add-Row([string]$area, [string]$check, [string]$found, [ValidateSet('OK', 'CHECK', 'UNKNOWN', 'INFO')][string]$status, [string]$why = '') {
    $rows.Add([pscustomobject]@{ Area = $area; Check = $check; Found = (Scrub $found); Status = $status; Why = $why })
}
function Try-Check([string]$area, [string]$check, [scriptblock]$body) {
    try { & $body }
    catch { Add-Row $area $check ("Could not read: " + ($_.Exception.Message -split "`n")[0]) 'UNKNOWN' }
}
function Get-RegValue([string]$path, [string]$name) {
    $item = Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$name
}

Write-Host "Checking this PC (read-only)..."

# --- system and updates ---
Try-Check 'System' 'Windows version' {
    $os = Get-CimInstance Win32_OperatingSystem
    Add-Row 'System' 'Windows version' ("{0} (build {1})" -f $os.Caption, $os.BuildNumber) 'INFO'
}
Try-Check 'Updates' 'Last update installed' {
    $last = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($null -eq $last) { Add-Row 'Updates' 'Last update installed' 'No update history found' 'UNKNOWN'; return }
    $days = [int]((Get-Date) - $last.InstalledOn).TotalDays
    $status = if ($days -le 45) { 'OK' } else { 'CHECK' }
    Add-Row 'Updates' 'Last update installed' ("{0} ({1} days ago, {2})" -f $last.InstalledOn.ToString('yyyy-MM-dd'), $days, $last.HotFixID) $status 'Windows updates fix known holes; more than about 45 days behind is a risk.'
}

# --- antivirus ---
Try-Check 'Antivirus' 'Antivirus products' {
    $av = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct
    $names = ($av | ForEach-Object { $_.displayName }) -join ', '
    $script:otherAv = @($av | Where-Object { $_.displayName -notmatch '^(Windows|Microsoft) Defender' }).Count -gt 0
    if ($names) { Add-Row 'Antivirus' 'Antivirus products' $names 'INFO' } else { Add-Row 'Antivirus' 'Antivirus products' 'None registered' 'CHECK' 'No antivirus is registered with Windows Security.' }
}
Try-Check 'Antivirus' 'Microsoft Defender' {
    $mp = Get-MpComputerStatus
    $ok = $mp.AMServiceEnabled -and $mp.RealTimeProtectionEnabled
    $age = if ($mp.AntivirusSignatureAge -ge 65535) { 'unknown' } else { "$($mp.AntivirusSignatureAge) day(s) old" }
    if (-not $ok -and $script:otherAv) {
        Add-Row 'Antivirus' 'Microsoft Defender' 'Off, because another antivirus is active' 'OK' 'Windows turns Defender off when another antivirus takes over.'
        return
    }
    $status = if ($ok -and $mp.AntivirusSignatureAge -le 7) { 'OK' } else { 'CHECK' }
    Add-Row 'Antivirus' 'Microsoft Defender' ("Real-time protection {0}; signatures {1}" -f $(if ($mp.RealTimeProtectionEnabled) { 'on' } else { 'off' }), $age) $status 'With no other antivirus, Defender should be on and up to date.'
}

# --- firewall and network ---
Try-Check 'Firewall' 'Firewall profiles' {
    foreach ($p in Get-NetFirewallProfile) {
        $status = if ($p.Enabled -and "$($p.DefaultInboundAction)" -ne 'Allow') { 'OK' } else { 'CHECK' }
        Add-Row 'Firewall' ("Profile: " + $p.Name) ("Enabled: {0}; default inbound: {1}" -f $p.Enabled, $p.DefaultInboundAction) $status 'Each profile should be on and block inbound by default.'
    }
}
Try-Check 'Network' 'Network type' {
    foreach ($c in Get-NetConnectionProfile) {
        Add-Row 'Network' 'Network type' ("{0}: {1}" -f $c.InterfaceAlias, $c.NetworkCategory) 'INFO' 'Public is the safer choice on networks you do not control (cafes, hotels).'
    }
}
$riskyPorts = @{ 21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'File sharing (SMB)'; 1433 = 'SQL Server'; 3306 = 'MySQL'; 3389 = 'Remote Desktop'; 5900 = 'VNC'; 5985 = 'PowerShell remoting'; 5986 = 'PowerShell remoting' }
Try-Check 'Exposure' 'Listening ports' {
    $procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    $listen = Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique
    foreach ($l in $listen) {
        $all = $l.LocalAddress -in @('0.0.0.0', '::')
        if (-not $all) { continue }   # bound to this PC only (127.0.0.1 etc): not reachable from the network
        $port = [int]$l.LocalPort
        $proc = $procs[[int]$l.OwningProcess]; if (-not $proc) { $proc = 'unknown' }
        if ($port -in @(135, 139, 445)) {
            Add-Row 'Exposure' ("Port {0} ({1})" -f $port, $riskyPorts[$port]) ("Listening on all networks, program: {0}" -f $proc) 'INFO' 'Normal on Windows. What matters is whether the firewall lets other devices in (see the firewall rows).'
        } elseif ($riskyPorts.ContainsKey($port)) {
            Add-Row 'Exposure' ("Port {0} ({1})" -f $port, $riskyPorts[$port]) ("Listening on all networks, program: {0}" -f $proc) 'CHECK' 'A commonly attacked service. Fine only if you need it and the firewall limits who can reach it.'
        } elseif ($port -lt 49152) {
            Add-Row 'Exposure' ("Port {0}" -f $port) ("Listening on all networks, program: {0}" -f $proc) 'INFO'
        }
    }
    $high = @($listen | Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') -and [int]$_.LocalPort -ge 49152 }).Count
    if ($high) { Add-Row 'Exposure' 'High ports (49152+)' ("{0} listening, mostly Windows services" -f $high) 'INFO' }
}
Try-Check 'Exposure' 'Firewall rules opening risky ports' {
    $open = foreach ($r in Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow) {
        $pf = $r | Get-NetFirewallPortFilter
        foreach ($p in @($pf.LocalPort)) {
            if ("$p" -match '^\d+$' -and $riskyPorts.ContainsKey([int]$p)) {
                $af = $r | Get-NetFirewallAddressFilter
                [pscustomobject]@{ Port = [int]$p; Rule = $r.DisplayName; From = (@($af.RemoteAddress) -join ', '); Profile = "$($r.Profile)" }
            }
        }
    }
    if (-not $open) { Add-Row 'Exposure' 'Firewall rules opening risky ports' 'None' 'OK'; return }
    foreach ($o in $open | Sort-Object Port, Rule -Unique) {
        $homeOrPublic = $o.Profile -match 'Any|Private|Public'
        $status = if ($o.From -in @('Any', '*') -and $homeOrPublic) { 'CHECK' } else { 'INFO' }
        Add-Row 'Exposure' ("Firewall allows port {0}" -f $o.Port) ("Rule '{0}', from: {1}, profiles: {2}" -f $o.Rule, $o.From, $o.Profile) $status 'Allowed from Any on a Private or Public network means any device there can reach this port. Domain applies only on a company network.'
    }
}

# --- remote access ---
Try-Check 'Remote access' 'Remote Desktop' {
    $deny = Get-RegValue 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($deny -eq 1) { Add-Row 'Remote access' 'Remote Desktop' 'Off' 'OK'; return }
    $nla = Get-RegValue 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    Add-Row 'Remote access' 'Remote Desktop' ("On; Network Level Authentication: {0}" -f $(if ($nla -eq 1) { 'on' } else { 'off' })) 'CHECK' 'Turn it off unless you use it; never expose it to the internet.'
}
Try-Check 'Remote access' 'Remote services' {
    foreach ($s in Get-Service -Name WinRM, sshd, TermService -ErrorAction SilentlyContinue) {
        $status = if ("$($s.Status)" -eq 'Running' -and $s.Name -ne 'TermService') { 'CHECK' } else { 'INFO' }
        Add-Row 'Remote access' ("Service: " + $s.DisplayName) ("{0}, starts {1}" -f $s.Status, $s.StartType) $status
    }
}

# --- file sharing ---
Try-Check 'File sharing' 'SMB version 1' {
    $smb = Get-SmbServerConfiguration
    $status = if ($smb.EnableSMB1Protocol) { 'CHECK' } else { 'OK' }
    Add-Row 'File sharing' 'SMB version 1' $(if ($smb.EnableSMB1Protocol) { 'On' } else { 'Off' }) $status 'SMB1 is outdated and was used by WannaCry; it should be off.'
}
Try-Check 'File sharing' 'Shared folders' {
    $shares = Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|print\$|[A-Z]\$)$' }
    if (-not $shares) { Add-Row 'File sharing' 'Shared folders' 'None' 'OK'; return }
    foreach ($sh in $shares) {
        $everyone = Get-SmbShareAccess -Name $sh.Name | Where-Object { $_.AccountName -match 'Everyone|Guest' -and "$($_.AccessControlType)" -eq 'Allow' }
        $status = if ($everyone) { 'CHECK' } else { 'INFO' }
        $who = if ($everyone) { 'Everyone/Guest can access' } else { 'named accounts only' }
        Add-Row 'File sharing' ("Share: " + (Hide $sh.Name 'share')) $who $status 'A share open to Everyone can be read by anyone on the network.'
    }
}

# --- accounts and sign-in ---
Try-Check 'Accounts' 'Administrators' {
    $members = Get-LocalGroupMember -SID 'S-1-5-32-544'
    $names = ($members | ForEach-Object { Hide (($_.Name -split '\\')[-1]) 'account' }) -join ', '
    $status = if (@($members).Count -le 2) { 'OK' } else { 'CHECK' }
    Add-Row 'Accounts' 'Members of Administrators' ("{0}: {1}" -f @($members).Count, $names) $status 'Daily work is safer from a standard account; keep admins few.'
}
Try-Check 'Accounts' 'Built-in accounts' {
    foreach ($u in Get-LocalUser | Where-Object { $_.SID.Value -match '-(500|501)$' }) {
        $label = if ($u.SID.Value -match '-500$') { 'Built-in Administrator' } else { 'Guest' }
        Add-Row 'Accounts' $label $(if ($u.Enabled) { 'Enabled' } else { 'Disabled' }) $(if ($u.Enabled) { 'CHECK' } else { 'OK' }) 'These well-known accounts should stay disabled.'
    }
}
Try-Check 'Accounts' 'User Account Control' {
    $lua = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    Add-Row 'Accounts' 'User Account Control' $(if ($lua -eq 0) { 'Off' } else { 'On' }) $(if ($lua -eq 0) { 'CHECK' } else { 'OK' }) 'UAC asks before programs get admin rights.'
}
Try-Check 'Accounts' 'Automatic sign-in' {
    $key = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $auto = (Get-RegValue $key.PSPath 'AutoAdminLogon') -eq '1'
    $stored = $key.GetValueNames() -contains 'DefaultPassword'   # only checks that it exists; never reads it
    $status = if ($auto -or $stored) { 'CHECK' } else { 'OK' }
    $found = "Automatic sign-in: {0}; a password is stored in the registry: {1}" -f $(if ($auto) { 'on' } else { 'off' }), $(if ($stored) { 'yes' } else { 'no' })
    Add-Row 'Accounts' 'Automatic sign-in' $found $status 'Anyone who turns the PC on gets in; a stored password can be read by programs.'
}

# --- disk and boot ---
Try-Check 'Disk' 'Disk encryption (BitLocker)' {
    if (-not $isAdmin) { Add-Row 'Disk' 'Disk encryption (BitLocker)' 'Needs an administrator PowerShell to read' 'UNKNOWN'; return }
    $sys = Get-BitLockerVolume -MountPoint $env:SystemDrive
    $on = "$($sys.ProtectionStatus)" -eq 'On'
    Add-Row 'Disk' 'Disk encryption (BitLocker)' ("{0}: {1}" -f $env:SystemDrive, $sys.ProtectionStatus) $(if ($on) { 'OK' } else { 'CHECK' }) 'Without it, a lost or stolen laptop gives up all its files.'
}
Try-Check 'Disk' 'Secure Boot' {
    if (-not $isAdmin) { Add-Row 'Disk' 'Secure Boot' 'Needs an administrator PowerShell to read' 'UNKNOWN'; return }
    $sb = Confirm-SecureBootUEFI
    Add-Row 'Disk' 'Secure Boot' $(if ($sb) { 'On' } else { 'Off' }) $(if ($sb) { 'OK' } else { 'CHECK' })
}

# --- AI on this PC ---
Try-Check 'AI on this PC' 'Windows Recall' {
    $ai = 'SOFTWARE\Policies\Microsoft\Windows\WindowsAI'
    $offByPolicy = ((Get-RegValue "HKLM:\$ai" 'DisableAIDataAnalysis') -eq 1) -or ((Get-RegValue "HKCU:\$ai" 'DisableAIDataAnalysis') -eq 1) -or ((Get-RegValue "HKLM:\$ai" 'AllowRecallEnablement') -eq 0)
    # Recall keeps its snapshots here; only checks that the folder exists, never opens it.
    $store = Get-Item -LiteralPath (Join-Path $env:LOCALAPPDATA 'CoreAIPlatform.00\UKP') -ErrorAction SilentlyContinue
    $feature = $null
    if ($isAdmin) {
        try { $f = Get-WindowsOptionalFeature -Online -FeatureName Recall -ErrorAction Stop; if ($f) { $feature = "$($f.State)" } } catch { $feature = 'NotPresent' }
    }
    $why = 'Recall saves screenshots of nearly everything on screen, including confidential files and AI chats, and makes them searchable.'
    if ($store) { Add-Row 'AI on this PC' 'Windows Recall' 'Recall has saved snapshots for this user' 'CHECK' $why }
    elseif ($offByPolicy) { Add-Row 'AI on this PC' 'Windows Recall' 'Turned off by policy' 'OK' $why }
    elseif ($feature -eq 'Enabled') { Add-Row 'AI on this PC' 'Windows Recall' 'Installed and not turned off by policy' 'CHECK' $why }
    elseif ($feature) { Add-Row 'AI on this PC' 'Windows Recall' 'Not installed' 'OK' $why }
    else { Add-Row 'AI on this PC' 'Windows Recall' 'No saved snapshots for this user; no policy turns it off (run as administrator to see if it is installed)' 'INFO' $why }
}
Try-Check 'AI on this PC' 'Copilot in Windows' {
    $cp = 'SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'
    $off = ((Get-RegValue "HKLM:\$cp" 'TurnOffWindowsCopilot') -eq 1) -or ((Get-RegValue "HKCU:\$cp" 'TurnOffWindowsCopilot') -eq 1)
    Add-Row 'AI on this PC' 'Copilot in Windows policy' $(if ($off) { 'Turned off by policy' } else { 'Not managed by policy' }) 'INFO' 'A company can allow, limit or turn off the built-in Copilot with a policy.'
}
Try-Check 'AI on this PC' 'AI desktop apps' {
    $pattern = 'ChatGPT|Claude|Copilot|Perplexity|Gemini|Ollama|LM Studio|GPT4All|Cursor|Windsurf|Otter|Fireflies'
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $names = @(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName } | Where-Object { $_ -match $pattern })
    $names += @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern } | ForEach-Object { $_.Name })
    # Drop version numbers so the same app keeps the same name month to month.
    $apps = $names | ForEach-Object { ($_ -replace '\s+(version\s+)?v?\d+(\.\d+)+.*$', '').Trim() } | Where-Object { $_ } | Sort-Object -Unique
    if (-not $apps) { Add-Row 'AI on this PC' 'AI desktop apps' 'None found' 'OK'; return }
    foreach ($a in $apps) {
        Add-Row 'AI on this PC' ("AI app: " + $a) 'Installed' 'INFO' 'Check that this AI tool is approved for company data.'
    }
}

# --- which PC this is, in the JSON ---
$deviceLabel = $Label
if (-not $deviceLabel) {
    if ($ShowNames) { $deviceLabel = $pcName }
    else {
        $guid = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Cryptography' 'MachineGuid'
        if (-not $guid) { $guid = $pcName }
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("$guid"))
        $deviceLabel = 'PC-' + (($hash[0..2] | ForEach-Object { $_.ToString('x2') }) -join '')
    }
}

# --- write the report ---
$count =@{}; foreach ($s in 'CHECK', 'OK', 'UNKNOWN', 'INFO') { $count[$s] = @($rows | Where-Object Status -eq $s).Count }
$cell = { param($t) ($t -replace '\|', '/' -replace "[\r\n]+", ' ') }
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('# PC security check')
$lines.Add('')
$lines.Add(("Made by Check-MyPC.ps1 on {0}. Read-only: nothing on this PC was changed." -f (Get-Date -Format 'yyyy-MM-dd HH:mm')))
$lines.Add(("Ran as administrator: {0}. Names hidden: {1}." -f $(if ($isAdmin) { 'yes' } else { 'no' }), $(if ($ShowNames) { 'no' } else { 'yes (THIS-PC, user, account-N, share-N)' })))
$lines.Add('')
$lines.Add(("**Summary:** {0} to check, {1} OK, {2} unknown, {3} for information." -f $count['CHECK'], $count['OK'], $count['UNKNOWN'], $count['INFO']))
$lines.Add('')
$lines.Add('Status: CHECK = worth a look; OK = looks fine; UNKNOWN = could not read; INFO = context only.')
$lines.Add('')
foreach ($area in ($rows | ForEach-Object Area | Select-Object -Unique)) {
    $lines.Add("## $area")
    $lines.Add('')
    $lines.Add('| Status | Check | Found | Why it matters |')
    $lines.Add('|---|---|---|---|')
    foreach ($r in $rows | Where-Object Area -eq $area) {
        $lines.Add(("| {0} | {1} | {2} | {3} |" -f $r.Status, (& $cell $r.Check), (& $cell $r.Found), (& $cell $r.Why)))
    }
    $lines.Add('')
}
$lines.Add('---')
$lines.Add('Before sharing this file, read it. It describes how this PC is set up, so share it only with someone you trust to help.')
[IO.File]::WriteAllLines($Out, $lines, (New-Object Text.UTF8Encoding($false)))

$jsonPath = $null
if ($Json) {
    $jsonPath = [IO.Path]::ChangeExtension($Out, '.json')
    if ($jsonPath -eq $Out) { $jsonPath = "$Out.results.json" }
    $doc = [ordered]@{
        schema       = 1
        tool         = 'Check-MyPC'
        version      = $Version
        collected_at = (Get-Date).ToUniversalTime().ToString('o')
        device       = $deviceLabel
        ran_as_admin = [bool]$isAdmin
        names_hidden = (-not $ShowNames)
        rows         = @($rows | ForEach-Object { [ordered]@{ area = $_.Area; check = $_.Check; found = $_.Found; status = $_.Status; why = $_.Why } })
    }
    [IO.File]::WriteAllLines($jsonPath, [string[]]@($doc | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
}

Write-Host ""
Write-Host ("Done. {0} item(s) worth a look, {1} OK, {2} unknown." -f $count['CHECK'], $count['OK'], $count['UNKNOWN'])
Write-Host ("Report: {0}" -f $Out)
if ($jsonPath) { Write-Host ("JSON for the AI Readiness report: {0} (PC shown as {1})" -f $jsonPath, $deviceLabel) }
Write-Host "Nothing was changed or sent. Read the report before sharing it."
