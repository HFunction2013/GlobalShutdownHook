#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$BinaryDirectory,
    [Parameter(Mandatory = $true)][string]$ResultDirectory,
    [ValidateSet('GlobalShutdownHook', 'Auxiliary')][string]$OnlyDriver = 'GlobalShutdownHook',
    [switch]$LoadOnly
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $ResultDirectory | Out-Null
$logPath = Join-Path $ResultDirectory 'runtime.log'
$results = [System.Collections.Generic.List[object]]::new()
$loadedNames = [System.Collections.Generic.List[string]]::new()
$probeExitCode = $null
$clientStatusExitCode = $null
$script:commandNumber = 0

function Write-Stage([string]$Message) {
    $line = "[$(Get-Date -Format o)] $Message"
    Write-Host $line
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}

# Run potentially blocking service/IOCTL clients with redirected output and a
# hard timeout. A hung sc.exe or probe must not hide earlier stage evidence.
function Invoke-Bounded([string]$File, [string[]]$Arguments, [int]$TimeoutSeconds = 30) {
    $script:commandNumber++
    $stdout = Join-Path $ResultDirectory "command-$script:commandNumber.stdout.txt"
    $stderr = Join-Path $ResultDirectory "command-$script:commandNumber.stderr.txt"
    Write-Stage "START ($TimeoutSeconds s): $File $($Arguments -join ' ')"
    $process = Start-Process -FilePath $File -ArgumentList $Arguments `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
        -PassThru -NoNewWindow
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        Write-Stage "TIMEOUT after $TimeoutSeconds s: $File (PID=$($process.Id))"
        & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Host
        return 124
    }
    $process.WaitForExit()
    foreach ($path in @($stdout, $stderr)) {
        if (Test-Path $path) {
            $content = Get-Content -Raw -Path $path
            if ($content) {
                Write-Host $content
                Add-Content -Path $logPath -Value $content -Encoding UTF8
            }
        }
    }
    Write-Stage "EXIT $($process.ExitCode): $File"
    return $process.ExitCode
}

function Remove-CiService([string]$Name) {
    Invoke-Bounded 'sc.exe' @('stop', $Name) 15 | Out-Null
    Invoke-Bounded 'sc.exe' @('delete', $Name) 15 | Out-Null
}

$os = Get-CimInstance Win32_OperatingSystem
Write-Stage "CI OS: $($os.Caption) build $($os.BuildNumber) ($($os.Version)); not Windows 10 19044"
$signTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Filter signtool.exe -Recurse |
    Where-Object FullName -Match '\\x64\\signtool\.exe$' | Select-Object -First 1 -ExpandProperty FullName
if (-not $signTool) { throw 'signtool.exe not found' }

$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=GshCiEphemeralTest' `
    -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1) `
    -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256
foreach ($storeName in @('Root', 'TrustedPublisher')) {
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'LocalMachine')
    $store.Open('ReadWrite')
    $store.Add($cert)
    $store.Close()
}

try {
    foreach ($driverName in @($OnlyDriver)) {
        Write-Stage "Preparing $driverName"
        $serviceName = "GshCi$driverName"
        $driverPath = Join-Path $BinaryDirectory "$driverName.sys"
        if (-not (Test-Path $driverPath)) { throw "Missing driver: $driverPath" }
        $signExit = Invoke-Bounded $signTool @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint, $driverPath)
        if ($signExit -ne 0) { throw "Test signing failed for ${driverName}: $signExit" }
        $signature = Get-AuthenticodeSignature -FilePath $driverPath
        Write-Stage "$driverName signature: $($signature.Status)"

        $createExit = Invoke-Bounded 'sc.exe' @('create', $serviceName, 'type=', 'kernel', 'start=', 'demand', 'binPath=', $driverPath)
        if ($createExit -ne 0) { throw "sc create failed for ${driverName}: $createExit" }
        $startExitCode = Invoke-Bounded 'sc.exe' @('start', $serviceName) 30
        $loaded = $startExitCode -eq 0
        if ($loaded) { $loadedNames.Add($driverName) }
        $results.Add([pscustomobject]@{
            Driver = $driverName
            OsBuild = $os.BuildNumber
            SignatureStatus = [string]$signature.Status
            ServiceStartExitCode = $startExitCode
            Loaded = $loaded
        })

        if ($loaded -and $driverName -eq 'GlobalShutdownHook') {
            $clientStatusExitCode = Invoke-Bounded (Join-Path $BinaryDirectory 'ShutdownHookClient.exe') @('status')
        }
    }

    if (-not $LoadOnly -and $loadedNames -contains 'Auxiliary') {
        Write-Stage 'Starting non-CRITICAL Auxiliary PPL/DKOM/terminate probe'
        $probeExitCode = Invoke-Bounded (Join-Path $BinaryDirectory 'RuntimeProbe.exe') @() 45
    }
    if (-not $LoadOnly -and $loadedNames -contains 'GlobalShutdownHook') {
        $clientQuitExitCode = Invoke-Bounded (Join-Path $BinaryDirectory 'ShutdownHookClient.exe') @('quit') 45
        Write-Stage "Client quit exit: $clientQuitExitCode"
    }
} catch {
    Write-Stage "HARNESS ERROR: $($_.Exception.Message)"
} finally {
    Write-Stage 'Cleanup started'
    if ($LoadOnly) {
        Write-Stage 'LoadOnly: service intentionally left running for the next CI step'
    } else {
        foreach ($name in @('GshCiAuxiliary', 'GshCiGlobalShutdownHook')) {
            Remove-CiService $name
        }
    }
    foreach ($storeName in @('Root', 'TrustedPublisher', 'My')) {
        $location = if ($storeName -eq 'My') { 'CurrentUser' } else { 'LocalMachine' }
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, $location)
        $store.Open('ReadWrite')
        $store.Remove($cert)
        $store.Close()
    }
    Write-Stage 'Cleanup finished'
}

[pscustomobject]@{
    Drivers = $results
    ClientStatusExitCode = $clientStatusExitCode
    AuxiliaryProbeExitCode = $probeExitCode
    ZeroProbeFailuresMeansAllPassed = ($probeExitCode -eq 0)
} | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $ResultDirectory 'runtime-results.json') -Encoding UTF8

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
$summaryLines += "Auxiliary PPL/DKOM/terminate probe exit code: $probeExitCode (0 = all checks passed; 124 = timeout)"
$summaryLines += 'No shutdown, BgSrv CRITICAL mode, RTCore64, or boot-policy modification was attempted.'
$summaryText = $summaryLines -join [Environment]::NewLine
Write-Host $summaryText
Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summaryText -Encoding UTF8
Set-Content -Path (Join-Path $ResultDirectory 'summary.txt') -Value $summaryText -Encoding UTF8
