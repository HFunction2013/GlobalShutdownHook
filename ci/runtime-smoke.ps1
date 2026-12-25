#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Attempt a bounded driver-load smoke test on an ephemeral CI runner.
.DESCRIPTION
  Does not enable test signing, change boot policy, start BgSrv, issue a
  shutdown, or load RTCore64. The actual service-start result is recorded;
  a signature-policy rejection is a test result, not a script failure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinaryDirectory,
    [Parameter(Mandatory = $true)][string]$ResultDirectory
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $ResultDirectory | Out-Null
$results = [System.Collections.Generic.List[object]]::new()

$os = Get-CimInstance Win32_OperatingSystem
Write-Host "CI OS: $($os.Caption) build $($os.BuildNumber) ($($os.Version))"
Write-Host 'NOTE: hosted Windows Server 2022 is not a Windows 10 19044 validation environment.'

try {
    $secureBoot = Confirm-SecureBootUEFI
    Write-Host "Secure Boot: $secureBoot"
} catch {
    Write-Host "Secure Boot: unavailable ($($_.Exception.Message))"
}
& bcdedit.exe /enum '{current}' | Out-Host

function Remove-CiService([string]$Name) {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $service -and $service.Status -ne 'Stopped') {
        & sc.exe stop $Name | Out-Host
        Start-Sleep -Seconds 2
    }
    & sc.exe delete $Name | Out-Host
}

foreach ($driverName in @('GlobalShutdownHook', 'Auxiliary')) {
    $serviceName = "GshCi$driverName"
    $driverPath = Join-Path $BinaryDirectory "$driverName.sys"
    Remove-CiService $serviceName

    if (-not (Test-Path $driverPath)) {
        throw "Missing driver: $driverPath"
    }

    $signature = Get-AuthenticodeSignature -FilePath $driverPath
    Write-Host "$driverName signature status: $($signature.Status)"
    & sc.exe create $serviceName type= kernel start= demand binPath= $driverPath | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "sc create failed for ${driverName}: $LASTEXITCODE"
    }

    $startOutput = & sc.exe start $serviceName 2>&1 | Out-String
    $startExitCode = $LASTEXITCODE
    $startOutput | Out-Host
    $loaded = $startExitCode -eq 0

    if ($loaded -and $driverName -eq 'GlobalShutdownHook') {
        $client = Join-Path $BinaryDirectory 'ShutdownHookClient.exe'
        & $client status 2>&1 | Out-Host
        $queryExitCode = $LASTEXITCODE
    } else {
        $queryExitCode = $null
    }

    $results.Add([pscustomobject]@{
        Driver = $driverName
        OsBuild = $os.BuildNumber
        SignatureStatus = [string]$signature.Status
        ServiceStartExitCode = $startExitCode
        ServiceStartOutput = $startOutput.Trim()
        Loaded = $loaded
        ClientStatusExitCode = $queryExitCode
    })

    # A successful load is stopped immediately; no interception is exercised.
    Remove-CiService $serviceName
}

$jsonPath = Join-Path $ResultDirectory 'runtime-results.json'
$results | ConvertTo-Json -Depth 4 | Set-Content -Path $jsonPath -Encoding UTF8
$summary = $results | Format-Table Driver, SignatureStatus, ServiceStartExitCode, Loaded, ClientStatusExitCode -AutoSize | Out-String
Write-Host $summary
$summary | Set-Content -Path (Join-Path $ResultDirectory 'summary.txt') -Encoding UTF8

$summaryLines = @(
    '## Driver runtime smoke (issue #12)',
    '',
    "Runner OS: $($os.Caption), build $($os.BuildNumber). Not Windows 10 19044.",
    '',
    '| Driver | Signature | sc start exit | Loaded | Client status exit |',
    '| --- | --- | ---: | --- | ---: |'
)
foreach ($result in $results) {
    $summaryLines += "| $($result.Driver) | $($result.SignatureStatus) | $($result.ServiceStartExitCode) | $($result.Loaded) | $($result.ClientStatusExitCode) |"
}
$summaryLines += ''
$summaryLines += 'No shutdown, BgSrv CRITICAL mode, DKOM, PPL, RTCore64, or boot-policy modification was attempted.'
$summaryLines -join [Environment]::NewLine | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding UTF8
