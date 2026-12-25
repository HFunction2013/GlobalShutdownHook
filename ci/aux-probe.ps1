#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)][string]$BinaryDirectory,
    [Parameter(Mandatory = $true)][string]$ResultDirectory,
    [ValidateSet('all', 'ppl', 'dkom', 'terminate')][string]$Test = 'all',
    [switch]$KeepLoaded
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $ResultDirectory | Out-Null
$log = Join-Path $ResultDirectory 'probe.log'
$stdout = Join-Path $ResultDirectory 'probe.stdout.txt'
$stderr = Join-Path $ResultDirectory 'probe.stderr.txt'
"Starting Auxiliary $Test probe at $(Get-Date -Format o)" | Tee-Object -FilePath $log
$p = Start-Process (Join-Path $BinaryDirectory 'RuntimeProbe.exe') -ArgumentList $Test -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -NoNewWindow
if (-not $p.WaitForExit(45000)) {
    "TIMEOUT: RuntimeProbe did not exit within 45 seconds" | Tee-Object -FilePath $log -Append
    & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Host
    $exitCode = 124
} else {
    $p.WaitForExit()
    $exitCode = $p.ExitCode
}
foreach ($path in @($stdout, $stderr)) {
    if (Test-Path $path) {
        Get-Content $path | Tee-Object -FilePath $log -Append | Out-Host
    }
}
"Probe exit: $exitCode" | Tee-Object -FilePath $log -Append | Out-Host
"Probe exit: $exitCode" | Set-Content (Join-Path $ResultDirectory 'probe-result.txt') -Encoding UTF8
if (-not $KeepLoaded) {
    # The terminate probe sets QUITTING, allowing normal unload.
    & sc.exe stop GshCiAuxiliary 2>&1 | Tee-Object -FilePath $log -Append | Out-Host
    & sc.exe delete GshCiAuxiliary 2>&1 | Tee-Object -FilePath $log -Append | Out-Host
}
