# Windows PowerShell 5.1. This file is inert until the per-VM serial is rendered.
param([ValidateSet('Prepare','Schedule','Observe')][string]$Mode = 'Observe')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$expected = '@@SERIAL@@'
$uuid = '@@UUID@@'
if ($expected -cnotmatch '^A09-[a-f0-9]{24}$' -or $uuid -cnotmatch '^[a-f0-9-]{36}$') { throw 'unrendered' }
$stage = 'C:\Stage'
$task = 'PSina-A09'
function Send-Record([string]$Message) {
    if ($Message -match '[\r\n]' -or $Message.Length -gt 4200) {throw 'invalid_record'}
    # Redirect bytes to COM1 as data, without interpreting a guest report as a command.
    $file = "C:\Windows\Temp\a09-$([guid]::NewGuid()).txt"
    try {
        [IO.File]::WriteAllText($file,"A09 $Message"+[Environment]::NewLine,[Text.Encoding]::ASCII)
        & "$env:SystemRoot\System32\cmd.exe" /d /c "type $file >COM1"
        if ($LASTEXITCODE) {throw 'record_failed'}
    } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
function Stop-Guest([string]$Action) {
    if ($Action -notin @('/r','/s')) {throw 'invalid_power_action'}
    & C:\Windows\System32\shutdown.exe $Action /t 5 /f
    if ($LASTEXITCODE) {throw 'guest_shutdown_failed'}
}
$failure = 'identity'
$mayStop = $false
try {
    if ($env:SystemRoot -ine 'C:\Windows' -or ![Environment]::Is64BitProcess -or
        ![Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {throw 'identity'}
    # This CD and the script are generated together in a fresh private
    # directory on Linux. Only a VM booted with this read-only CD can run
    # the observer. Do not rely on Windows exposing optional DMI fields.
    $failure = 'medium'
    $found = $false
    for ($i=0; $i -lt 12 -and !$found; $i++) {
        foreach ($letter in 'D','E','F','G','H') {
            $drive = [IO.DriveInfo]::new($letter)
            if ($drive.DriveType -ne [IO.DriveType]::CDRom -or !$drive.IsReady) {continue}
            $marker = $drive.RootDirectory.FullName + 'VMID.TXT'
            if ($drive.VolumeLabel -eq 'PSINA09' -and [IO.File]::Exists($marker) -and
                [IO.File]::ReadAllText($marker) -ceq "$uuid $expected") { $found = $true; break }
        }
        if (!$found) {Start-Sleep -Seconds 3}
    }
    if (!$found) {throw 'wrong_medium'}
    $failure = 'hostname'
    if ($env:COMPUTERNAME -ine 'PSINA-A09') {throw 'wrong_machine'}
    $failure = 'setup'
    if ($Mode -eq 'Prepare') {
        try {Send-Record 'prepare'} catch {}
        # SetupComplete stages the medium and schedules a separate SYSTEM job.
        New-Item -ItemType Directory -Path $stage | Out-Null
        & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
        if ($LASTEXITCODE) {throw 'stage_acl'}
        Copy-Item -LiteralPath $PSCommandPath -Destination "$stage\windows-guest.ps1"
        $failure = 'extract'
        & "$env:SystemRoot\System32\tar.exe" -xf (Join-Path $PSScriptRoot 'stage.tar') -C $stage
        if ($LASTEXITCODE) {throw 'stage_copy'}
        & "$stage\windows-guest.ps1" -Mode Schedule
        return
    }
    if ($Mode -eq 'Schedule') {
        Send-Record 'schedule'
        $failure = 'schedule'
        $run = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File C:\Stage\windows-guest.ps1 -Mode Observe'
        & schtasks.exe /Create /SC ONSTART /TN $task /TR $run /RU SYSTEM /RL HIGHEST
        if ($LASTEXITCODE) {throw 'schedule'}
        & schtasks.exe /Run /TN $task
        if ($LASTEXITCODE) {throw 'launch'}
        return
    }
    $failure = 'setup_timeout'
    Send-Record 'observe'
    $until = [DateTime]::UtcNow.AddMinutes(15)
    do {
        if ([DateTime]::UtcNow -gt $until) {throw 'setup_timeout'}
        Start-Sleep -Seconds 5
        $setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
    } while ($setup.SystemSetupInProgress -or $setup.OOBEInProgress)
    $mayStop = $true
    $failure = 'guest_environment'
    $os = $null
    for ($i=0; $i -lt 24 -and !$os; $i++) {
        try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
        if (!$os) { Start-Sleep -Seconds 5 }
    }
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if ($os.BuildNumber -ne '20348' -or $os.ProductType -ne 3) {throw 'wrong_os'}
    if ($version.InstallationType -ne 'Server Core') {throw 'wrong_type'}
    if ($version.EditionID -notin @('ServerStandardEval','ServerStandardEvalCor')) {throw 'wrong_edition'}
    if (@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True').Count -ne 0) {throw 'network'}
    Set-Location -LiteralPath $stage
    $marker = "$stage\awaiting-reboot"
    $before = !(Test-Path -LiteralPath $marker)
    if ($before) {
        $phase = 'before-boot'
        Send-Record $phase
        $failure = 'runtime'
        $needed = Get-Content -LiteralPath "$stage\runtime.txt" | Where-Object {
            $_ -cmatch '^(vcruntime|msvcp|concrt)14[a-z0-9_]*\.dll$' -and !(Test-Path -LiteralPath "$env:SystemRoot\System32\$_")
        }
        if ($needed) {
            $proc = Start-Process -FilePath "$stage\vc_redist.x64.exe" -ArgumentList '/install','/quiet','/norestart' -WindowStyle Hidden -PassThru -Wait
            if ($proc.ExitCode -notin @(0,3010)) {throw 'runtime'}
            Send-Record 'runtime-installed'
        }
        $failure = 'fixture'
        & "$stage\lab-cert.exe" "$stage\tls"
        if ($LASTEXITCODE) {throw 'certificate'}
        & icacls.exe "$stage\tls\key.pem" /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
        if ($LASTEXITCODE) {throw 'tls_acl'}
    } else {
        $phase = 'after-boot'
        Send-Record $phase
    }
    $failure = $phase
    $log = "$stage\$phase.log"
    & "$stage\node.exe" "$stage\test-install.mjs" $stage --disposable-github-vm $phase > $log
    if ($LASTEXITCODE) {
        $last = Get-Content -LiteralPath $log -Tail 1
        if ($last -cmatch '"failure":"([a-z0-9_]{1,112})"') { $failure = $Matches[1] }
        throw 'phase_failed'
    }
    if ($before) {
        $failure = 'restart'
        New-Item -ItemType File -Path $marker | Out-Null
        Send-Record 'awaiting-reboot'
        Stop-Guest '/r'
    } else {
        $failure = 'report'
        $report = [IO.File]::ReadAllText("$stage\evidence\report.json")
        if ($report.Length -gt 4096 -or $report -match '[\r\n]') {throw 'report'}
        Send-Record "report $report"
        Stop-Guest '/s'
    }
} catch {
    Send-Record "failed ${failure}_$($_.InvocationInfo.ScriptLineNumber)"
    if ($mayStop) { Stop-Guest '/s' }
    exit 1
}
