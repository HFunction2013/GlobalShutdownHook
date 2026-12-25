#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Test-sign and exercise the project's own drivers on an ephemeral CI runner.
.DESCRIPTION
  Creates a short-lived test certificate on the runner only. Does not change
  boot policy, start BgSrv, load RTCore64, or issue a shutdown/power action.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinaryDirectory,
    [Parameter(Mandatory = $true)][string]$ResultDirectory
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $ResultDirectory | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
$loadedNames = [System.Collections.Generic.List[string]]::new()
$probeExitCode = $null
$clientStatusExitCode = $null
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "CI OS: $($os.Caption) build $($os.BuildNumber) ($($os.Version))"
Write-Host 'NOTE: hosted Windows Server 2022 is not a Windows 10 19044 validation environment.'
& bcdedit.exe /enum '{current}' | Select-String 'testsigning|hypervisorlaunchtype' | Out-Host

$signTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Filter signtool.exe -Recurse |
    Where-Object FullName -Match '\\x64\\signtool\.exe$' | Select-Object -First 1 -ExpandProperty FullName
if (-not $signTool) { throw 'signtool.exe not found' }

# A disposable, non-exported test identity trusted only on this CI runner.
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=GshCiEphemeralTest' `
    -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1) `
    -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256
foreach ($storeName in @('Root', 'TrustedPublisher')) {
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'LocalMachine')
    $store.Open('ReadWrite')
    $store.Add($cert)
    $store.Close()
}

function Remove-CiService([string]$Name) {
    & sc.exe stop $Name 2>&1 | Out-Host
    Start-Sleep -Milliseconds 500
    & sc.exe delete $Name 2>&1 | Out-Host
}

try {
    foreach ($driverName in @('GlobalShutdownHook', 'Auxiliary')) {
        $serviceName = "GshCi$driverName"
        $driverPath = Join-Path $BinaryDirectory "$driverName.sys"
        if (-not (Test-Path $driverPath)) { throw "Missing driver: $driverPath" }

        & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint $driverPath | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Test signing failed for $driverName" }
        $signature = Get-AuthenticodeSignature -FilePath $driverPath
        Write-Host "$driverName signature status: $($signature.Status)"

        & sc.exe create $serviceName type= kernel start= demand binPath= $driverPath | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "sc create failed for ${driverName}: $LASTEXITCODE" }
        $startOutput = & sc.exe start $serviceName 2>&1 | Out-String
        $startExitCode = $LASTEXITCODE
        $startOutput | Out-Host
        $loaded = $startExitCode -eq 0
        if ($loaded) { $loadedNames.Add($driverName) }

        if ($loaded -and $driverName -eq 'GlobalShutdownHook') {
            & (Join-Path $BinaryDirectory 'ShutdownHookClient.exe') status 2>&1 | Out-Host
            $clientStatusExitCode = $LASTEXITCODE
        }

        $results.Add([pscustomobject]@{
            Driver = $driverName
            OsBuild = $os.BuildNumber
            SignatureStatus = [string]$signature.Status
            ServiceStartExitCode = $startExitCode
            ServiceStartOutput = $startOutput.Trim()
            Loaded = $loaded
        })
    }

    if ($loadedNames -contains 'Auxiliary') {
        # No CRITICAL process is created. This probe restores PPL/DKOM and
        # opens the legitimate quit window before attempting service unload.
        & (Join-Path $BinaryDirectory 'RuntimeProbe.exe') 2>&1 | Out-Host
        $probeExitCode = $LASTEXITCODE
    }

    if ($loadedNames -contains 'GlobalShutdownHook') {
        # Performs UNHOOK_ALL, sets Auxiliary QUITTING, and unloads via the
        # production client. No BgSrv exists in this CI-only test.
        & (Join-Path $BinaryDirectory 'ShutdownHookClient.exe') quit 2>&1 | Out-Host
        Write-Host "Client quit exit: $LASTEXITCODE"
    }
} finally {
    # Do not attempt to stop Auxiliary before RuntimeProbe sets QUITTING.
    foreach ($name in @('GshCiAuxiliary', 'GshCiGlobalShutdownHook')) {
        Remove-CiService $name
    }
    foreach ($storeName in @('Root', 'TrustedPublisher', 'My')) {
        $location = if ($storeName -eq 'My') { 'CurrentUser' } else { 'LocalMachine' }
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, $location)
        $store.Open('ReadWrite')
        $store.Remove($cert)
        $store.Close()
    }
}

$jsonPath = Join-Path $ResultDirectory 'runtime-results.json'
[pscustomobject]@{
    Drivers = $results
    ClientStatusExitCode = $clientStatusExitCode
    AuxiliaryProbeExitCode = $probeExitCode
    ZeroProbeFailuresMeansAllPassed = ($probeExitCode -eq 0)
} | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8

$summary = $results | Format-Table Driver, SignatureStatus, ServiceStartExitCode, Loaded -AutoSize | Out-String
Write-Host $summary
Write-Host "GSH status exit: $clientStatusExitCode; Auxiliary probe exit: $probeExitCode (0 means PPL/DKOM/terminate checks passed)"
$summaryLines = @(
    '## Driver runtime smoke (issue #12)', '',
    "Runner OS: $($os.Caption), build $($os.BuildNumber). Not Windows 10 19044.", '',
    '| Driver | Test signature | sc start exit | Loaded |', '| --- | --- | ---: | --- |'
)
foreach ($result in $results) {
    $summaryLines += "| $($result.Driver) | $($result.SignatureStatus) | $($result.ServiceStartExitCode) | $($result.Loaded) |"
}
$summaryLines += ''
$summaryLines += "GSH status IOCTL exit code: $clientStatusExitCode"
$summaryLines += "Auxiliary PPL/DKOM/terminate probe exit code: $probeExitCode (0 = all checks passed)"
$summaryLines += 'No shutdown, BgSrv CRITICAL mode, RTCore64, or boot-policy modification was attempted.'
$summaryLines -join [Environment]::NewLine | Add-Content -Path $env:GITHUB_STEP_SUMMARY -Encoding UTF8
$summaryLines -join [Environment]::NewLine | Set-Content -Path (Join-Path $ResultDirectory 'summary.txt') -Encoding UTF8
