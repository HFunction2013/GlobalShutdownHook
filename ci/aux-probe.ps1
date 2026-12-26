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
$script:reportedLines = 0
function Report-DkomOutput {
    if ($Test -ne 'dkom' -or -not (Test-Path $stdout)) { return }
    $lines = @(Get-Content $stdout)
    while ($script:reportedLines -lt $lines.Count) {
        $line = $lines[$script:reportedLines]
        $script:reportedLines++
        if ($line) { gh issue comment 15 --repo HFunction2013/GlobalShutdownHook --body $line }
    }
}
$p = Start-Process (Join-Path $BinaryDirectory 'RuntimeProbe.exe') -ArgumentList $Test -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -NoNewWindow
# Avoid timer-based waits here: if a driver hooks QPC/clocks and breaks them,
# WaitForExit(1000) never returns and no diagnostics are reported. HasExited
# uses a zero-timeout wait and the bounded CPU loop paces polling.
$spin = 0
while (-not $p.HasExited) {
    Report-DkomOutput
    for ($i = 0; $i -lt 250000; $i++) { $null = $i }
    $spin++
    if ($spin -ge 300) { break }
}
Report-DkomOutput
if (-not $p.HasExited) {
    "TIMEOUT: RuntimeProbe did not exit within 45 seconds" | Tee-Object -FilePath $log -Append
    if ($Test -eq 'dkom') {
        gh issue comment 15 --repo HFunction2013/GlobalShutdownHook --body 'TIMEOUT: RuntimeProbe did not exit within 45 seconds'
        exit 124
    }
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
