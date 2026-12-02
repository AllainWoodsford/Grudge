# RemoteWatch: looks for remote-control software and remote desktop sessions, stops them, and logs what it did.
# Installed with Grudge. Runs from a scheduled task at startup, sign-in and unlock. Use -ReportOnly to log without stopping anything.
param([string]$LogDir = 'C:\ProgramData\Grudge', [switch]$ReportOnly)
$ErrorActionPreference = 'SilentlyContinue'
$log = Join-Path $LogDir 'remote-watch-log.txt'
$found = New-Object System.Collections.Generic.List[string]
function Write-Log($msg) { Add-Content -LiteralPath $log -Value ("{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg) -Encoding UTF8 }

# Add a name here (regex) if you install a remote tool on purpose and want it left alone.
$allow = '^$'

# Process names of common remote-control tools (without .exe)
$procPattern = '^(rutserv|rfusclient|rutview|AnyDesk|TeamViewer.*|tv_w32|tv_x64|ScreenConnect.*|ConnectWise.*|SRService|SRManager|SRServer|strwinclt|Splashtop.*|AteraAgent|AgentPackage.*|LogMeIn.*|LMIGuardianSvc|GoToAssist.*|g2ax_.*|rustdesk|vncserver|winvnc.*|tvnserver|uvnc_service|rserver3|DWRCS|DWRCST|client32|meshagent.*|AA_v3|Supremo.*|ZA(Service|Connect).*|RemotePC.*|ngrok|remoting_host|remote_assistance_host|NinjaRMM.*|pcaui_rc|hvnc.*|tacticalrmm|SimpleHelp.*|Remote Access.*|fleetdeck.*|level-windows.*|action1.*|pdq.*connect.*)$'
# Product or company names inside the program file, for renamed copies
$vendorPattern = 'Remote Utilities|Usoris|TektonIT|Remote Manipulator|AnyDesk|TeamViewer|ScreenConnect|ConnectWise Control|Splashtop|Atera|LogMeIn|GoTo Resolve|RustDesk|RealVNC|TightVNC|UltraVNC|TigerVNC|Radmin|Famatech|DameWare|NetSupport|MeshCentral|Ammyy|Supremo|Zoho Assist|RemotePC|NinjaOne|SimpleHelp'

# 1. Remote-control programs that are running
foreach ($p in Get-CimInstance Win32_Process) {
    $name = [IO.Path]::GetFileNameWithoutExtension($p.Name)
    if ($name -match $allow) { continue }
    $why = $null
    if ($name -match $procPattern) { $why = 'known remote-control program name' }
    elseif ($p.ExecutablePath -and $p.ExecutablePath -notmatch '^(?i)[A-Z]:\\Windows\\') {
        $vi = (Get-Item -LiteralPath $p.ExecutablePath).VersionInfo
        if ("$($vi.ProductName) $($vi.CompanyName) $($vi.FileDescription)" -match $vendorPattern) { $why = "remote-control vendor in file details ($($vi.ProductName))" }
    }
    if ($why) {
        $action = 'reported only'
        if (-not $ReportOnly) { Stop-Process -Id $p.ProcessId -Force; $action = if (Get-Process -Id $p.ProcessId) { 'KILL FAILED' } else { 'killed' } }
        $found.Add("PROCESS $($p.Name) pid $($p.ProcessId) path [$($p.ExecutablePath)] - $why - $action")
    }
}

# 2. Services belonging to those tools: stop and disable
foreach ($s in Get-CimInstance Win32_Service) {
    if ($s.Name -match $allow) { continue }
    $exe = if ($s.PathName -match '^"?([^"]+?\.exe)') { [IO.Path]::GetFileNameWithoutExtension($matches[1]) }
    if ($exe -match $procPattern -or "$($s.Name) $($s.DisplayName)" -match $vendorPattern -or $s.Name -eq 'RManService') {
        $action = 'reported only'
        if (-not $ReportOnly) { Stop-Service -Name $s.Name -Force; Set-Service -Name $s.Name -StartupType Disabled; $action = 'stopped and disabled' }
        $found.Add("SERVICE $($s.Name) [$($s.PathName)] - $action")
    }
}

# 3. Windows Remote Desktop: sign off any remote session and make sure it is switched off
foreach ($line in (qwinsta 2>$null)) {
    if ($line -match 'rdp-tcp#\d+\s+(\S+)?\s+(\d+)\s+Active') {
        $action = 'reported only'
        if (-not $ReportOnly) { logoff $matches[2]; $action = 'signed off' }
        $found.Add("RDP SESSION id $($matches[2]) user [$($matches[1])] - $action")
    }
}
$ts = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
if ((Get-ItemProperty $ts).fDenyTSConnections -eq 0) {
    $action = 'reported only'
    if (-not $ReportOnly) { Set-ItemProperty $ts -Name fDenyTSConnections -Value 1; $action = 'switched off' }
    $found.Add("REMOTE DESKTOP was enabled - $action")
}

if ($found.Count -eq 0) { Write-Log 'OK    nothing found' }
else { foreach ($f in $found) { Write-Log "ALERT $f" } }
$found
