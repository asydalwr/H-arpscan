param(
    [string]$CertThumbprint = "",
    [string]$CertPfxPath = "",
    [string]$CertPfxPassword = "",
    [string]$OutputName = "setup.exe"
)

$ErrorActionPreference = "Stop"
if ($OutputName -notmatch '^[A-Za-z0-9._-]+\.exe$') {
    throw "Invalid OutputName '$OutputName'. Expected a simple .exe filename."
}
$setupDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDir = Split-Path -Parent $setupDir
$root = Split-Path -Parent $srcDir
Set-Location $root

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*\x64\signtool.exe" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) {
    throw "signtool.exe (x64) not found under Windows Kits\10\bin. Install the Windows 10/11 SDK."
}
$iconPath = Join-Path $root "src\WinArpExplorer.App\Assets\h-arpscan.ico"
$payloadZip = Join-Path $root "src\HArpscan.Setup\payload.zip"
$installerDir = Join-Path $root "dist\installer"
$setupExe = Join-Path $installerDir $OutputName
$publicCerPath = Join-Path $installerDir "H-arpscan-CodeSigning.cer"

New-Item -ItemType Directory -Force -Path $installerDir | Out-Null

$importedThumbprint = ""
try {
    if ($CertPfxPath) {
        if (-not (Test-Path $CertPfxPath)) {
            throw "Certificate PFX file not found: $CertPfxPath"
        }
        $securePass = if ($CertPfxPassword) {
            ConvertTo-SecureString -String $CertPfxPassword -AsPlainText -Force
        } else {
            $null
        }
        $importParams = @{
            FilePath          = $CertPfxPath
            CertStoreLocation = "Cert:\CurrentUser\My"
        }
        if ($securePass) {
            $importParams["Password"] = $securePass
        }
        $cert = Import-PfxCertificate @importParams
        $CertThumbprint = $cert.Thumbprint
        $importedThumbprint = $cert.Thumbprint
        Export-Certificate -Cert $cert -FilePath $publicCerPath -Force | Out-Null
        Write-Host "Using persistent PFX certificate (Thumbprint: $CertThumbprint)" -ForegroundColor Green
    } elseif ($CertThumbprint) {
        $existingCert = Get-ChildItem "Cert:\CurrentUser\My\$CertThumbprint" -ErrorAction SilentlyContinue
        if ($existingCert) {
            Export-Certificate -Cert $existingCert -FilePath $publicCerPath -Force | Out-Null
        }
        Write-Host "Using certificate from store (Thumbprint: $CertThumbprint)" -ForegroundColor Green
    } else {
        Write-Warning "No -CertPfxPath or -CertThumbprint supplied. Using a self-signed certificate; Windows SmartScreen may show an Unknown Publisher warning on other machines."
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq "CN=H-arpscan (asydalwr), O=asydalwr" } | Select-Object -First 1
        if (-not $cert) {
            $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=H-arpscan (asydalwr), O=asydalwr" -FriendlyName "H-arpscan Code Signing" -CertStoreLocation "Cert:\CurrentUser\My" -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
        }
        $CertThumbprint = $cert.Thumbprint
        Export-Certificate -Cert $cert -FilePath $publicCerPath -Force | Out-Null
    }

    & $signtool sign /sha1 $CertThumbprint /fd SHA256 /d "H-arpscan" /du "https://github.com/asydalwr" "dist\H-arpscan\H-arpscan.exe"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $signtool sign /sha1 $CertThumbprint /fd SHA256 /d "H-arpscan CLI" /du "https://github.com/asydalwr" "dist\H-arpscan\h-arpscan-cli.exe"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (Test-Path $payloadZip) { Remove-Item $payloadZip -Force }
    Compress-Archive -Path "dist\H-arpscan\*" -DestinationPath $payloadZip -CompressionLevel Optimal

    & $csc /nologo /target:winexe /platform:x64 /optimize+ `
        "/out:$setupExe" `
        "/win32icon:$iconPath" `
        "/resource:$payloadZip,payload.zip" `
        "/resource:$iconPath,h-arpscan.ico" `
        "/r:System.IO.Compression.dll" `
        "/r:System.IO.Compression.FileSystem.dll" `
        "/r:Microsoft.CSharp.dll" `
        "src\HArpscan.Setup\SetupProgram.cs"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $signtool sign /sha1 $CertThumbprint /fd SHA256 /d "H-arpscan Setup" /du "https://github.com/asydalwr" $setupExe
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "=== SIGNATURES ===" -ForegroundColor Cyan
    Get-AuthenticodeSignature "dist\H-arpscan\H-arpscan.exe", "dist\H-arpscan\h-arpscan-cli.exe", $setupExe |
        Format-Table Path, Status, @{N='Thumbprint';E={$_.SignerCertificate.Thumbprint}}, @{N='Subject';E={$_.SignerCertificate.Subject}} -AutoSize
} finally {
    if ($importedThumbprint) {
        Remove-Item "Cert:\CurrentUser\My\$importedThumbprint" -Force -ErrorAction SilentlyContinue
    }
}

