param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('BYOVD','testsigning','testsigning-cer')]
    [string]$Variant,
    [string]$Configuration = 'Release',
    [string]$Platform = 'x64',
    [string]$CertThumbprint = '',
    [string]$CertCerPath = '',
    [switch]$NoClean
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
if ($Variant -eq 'testsigning-cer' -and (-not $CertCerPath -or -not (Test-Path $CertCerPath))) {
    Write-Host '==> Generating HFunction2013 self-signed test certificate'
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=HFunction2013' `
        -FriendlyName 'HFunction2013' -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy Exportable -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(10)
    $cerDir = Join-Path $repoRoot 'dist'
    New-Item -ItemType Directory -Force -Path $cerDir | Out-Null
    $CertCerPath = Join-Path $cerDir 'HFunction2013.cer'
    Export-Certificate -Cert $cert -FilePath $CertCerPath | Out-Null
    if (-not $CertThumbprint) { $CertThumbprint = $cert.Thumbprint }
}
Push-Location $repoRoot
try {
    $projectPath = Join-Path $repoRoot 'userapp\ShutdownHookClient.vcxproj'
    $guiPath = Join-Path $repoRoot 'userapp\ClientGUI\ClientGUI.vcxproj'
    $bgsrvPath = Join-Path $repoRoot 'bgsrv\ShutdownHookBgSrv.vcxproj'
    $driverPath = Join-Path $repoRoot 'driver\GlobalShutdownHook\GlobalShutdownHook.vcxproj'
    $auxPath = Join-Path $repoRoot 'driver\Auxiliary\Auxiliary.vcxproj'

    Write-Host "==> Building variant $Variant ($Configuration|$Platform)"
    $msbuildArgs = @(
        (Join-Path $repoRoot 'GlobalShutdownHook.sln'),
        "/p:Configuration=$Configuration",
        "/p:Platform=$Platform",
        "/p:GshVariant=$Variant",
        '/m', '/v:minimal', '/nologo'
    )
    if (-not $NoClean) { $msbuildArgs += '/t:Rebuild' }
    & msbuild @msbuildArgs
    if ($LASTEXITCODE -ne 0) { throw "msbuild failed with exit code $LASTEXITCODE" }

    $outDir = Join-Path $repoRoot "bin\$Platform\$Configuration"
    $stage = Join-Path $repoRoot "dist\GlobalShutdownHook-$Platform-$Variant"
    $distDir = Join-Path $repoRoot 'dist'
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null

    $files = @(
        'GlobalShutdownHook.sys',
        'Auxiliary.sys',
        'ShutdownHookBgSrv.exe',
        'ShutdownHookClient.exe',
        'ClientGUI.exe'
    )
    foreach ($f in $files) {
        $src = Join-Path $outDir $f
        if (-not (Test-Path $src)) { throw "Missing build output: $src" }
        Copy-Item $src $stage -Force
    }
    foreach ($pdb in Get-ChildItem -Path $outDir -Filter '*.pdb' -ErrorAction SilentlyContinue) {
        Copy-Item $pdb.FullName $stage -Force
    }

    if ($Variant -ne 'BYOVD') {
        $tsBat = @"
@echo off
echo Enabling Windows test signing (requires administrator)...
bcdedit /set testsigning on
if errorlevel 1 (echo Failed to enable test signing. & exit /b 1)
echo Test signing enabled. Reboot Windows before loading the drivers.
"@
        Set-Content -Path (Join-Path $stage 'enable-testsigning.bat') -Value $tsBat -Encoding ASCII
    }
    if ($Variant -eq 'testsigning-cer') {
        if (-not $CertCerPath -or -not (Test-Path $CertCerPath)) {
            throw 'testsigning-cer package requires -CertCerPath pointing to HFunction2013.cer'
        }
        Copy-Item $CertCerPath (Join-Path $stage 'HFunction2013.cer') -Force
        $cerBat = @"
@echo off
echo Installing HFunction2013 test certificate (requires administrator)...
certutil -addstore -f Root "%~dp0HFunction2013.cer"
certutil -addstore -f TrustedPublisher "%~dp0HFunction2013.cer"
if errorlevel 1 (echo Failed to install certificate. & exit /b 1)
echo Certificate installed. Make sure test signing is enabled and Windows has been rebooted.
"@
        Set-Content -Path (Join-Path $stage 'install-cert.bat') -Value $cerBat -Encoding ASCII
    }

    $readme = @"
GlobalShutdownHook ($Platform, $Variant)
=========================================
Variant: $Variant
Run executables as Administrator.

Load mode:
  BYOVD            : loads drivers through the embedded gdrv BYOVD loader (no test signing required).
  testsigning      : loads test-signed drivers through the Service Control Manager; enable test signing
                     (run enable-testsigning.bat as Administrator and reboot) first.
  testsigning-cer  : same as testsigning, plus installs the bundled HFunction2013.cer into
                     LocalMachine\Root and LocalMachine\TrustedPublisher (install-cert.bat, or the
                     client installs the adjacent HFunction2013.cer automatically during Init).

Usage:
  ClientGUI.exe            - graphical control panel (UIAutomation-testable native controls)
  ShutdownHookClient.exe   - CLI (init/status/list/unhook/test/quit...)
  ShutdownHookBgSrv.exe    - background service started by the clients
"@
    Set-Content -Path (Join-Path $stage 'README.txt') -Value $readme -Encoding UTF8

    if ($CertThumbprint) {
        $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
        if (-not $signtool) {
            $candidates = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } | Sort-Object FullName -Descending
            if ($candidates) { $signtool = $candidates[0].FullName }
        }
        if (-not $signtool) { throw 'signtool.exe not found in PATH or Windows Kits' }
        Write-Host "==> Signing with HFunction2013 certificate ($CertThumbprint)"
        foreach ($f in Get-ChildItem -Path $stage -File | Where-Object { $_.Extension -in '.sys','.exe','.dll' }) {
            & $signtool sign /fd SHA256 /sha1 $CertThumbprint /d "GlobalShutdownHook" $f.FullName
            if ($LASTEXITCODE -ne 0) { throw "signtool failed for $($f.Name)" }
        }
    } else {
        Write-Warning 'No -CertThumbprint supplied; binaries are not Authenticode-signed.'
    }

    $zip = Join-Path $distDir "GlobalShutdownHook-$Platform-$Variant.zip"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    Write-Host "==> Packaged: $zip"
}
finally {
    Pop-Location
}
