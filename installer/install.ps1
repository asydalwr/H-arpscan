<#
.SYNOPSIS
    Installs or uninstalls H-arpscan from the local Release distribution.
    Does NOT bundle or silently install Npcap.
#>
param(
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\H-arpscan",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$desktopShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "H-arpscan.lnk"
$startMenuDir = Join-Path ([Environment]::GetFolderPath("Programs")) "H-arpscan"
$startMenuShortcut = Join-Path $startMenuDir "H-arpscan.lnk"

if ($Uninstall) {
    $resolvedInstall = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/')
    $root = [System.IO.Path]::GetPathRoot($resolvedInstall)
    $protected = @(
        [Environment]::GetFolderPath("UserProfile"),
        [Environment]::GetFolderPath("Desktop"),
        [Environment]::GetFolderPath("MyDocuments"),
        [Environment]::GetFolderPath("ProgramFiles"),
        [Environment]::GetFolderPath("ProgramFilesX86"),
        [Environment]::GetFolderPath("Windows"),
        [Environment]::GetFolderPath("System"),
        [Environment]::GetFolderPath("LocalApplicationData"),
        [Environment]::GetFolderPath("ApplicationData")
    ) | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/') }

    if ($resolvedInstall -eq $root.TrimEnd('\', '/') -or $protected -contains $resolvedInstall) {
        throw "Refusing to recursively remove protected directory '$resolvedInstall'."
    }

    if (Test-Path -LiteralPath $desktopShortcut) { Remove-Item -LiteralPath $desktopShortcut -Force }
    if (Test-Path -LiteralPath $startMenuDir) { Remove-Item -LiteralPath $startMenuDir -Recurse -Force }
    if (Test-Path -LiteralPath $resolvedInstall) { Remove-Item -LiteralPath $resolvedInstall -Recurse -Force }
    Write-Host "H-arpscan uninstalled from $resolvedInstall." -ForegroundColor Green
    exit 0
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$distDir = Join-Path (Split-Path -Parent $scriptDir) "dist\H-arpscan"

if (-not (Test-Path (Join-Path $distDir "H-arpscan.exe"))) {
    throw "Release build not found at '$distDir'. Run dotnet publish first."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path "$distDir\*" -Destination $InstallDir -Recurse -Force

$wsh = New-Object -ComObject WScript.Shell
foreach ($lnkPath in @($desktopShortcut, $startMenuShortcut)) {
    $parent = Split-Path -Parent $lnkPath
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $sc = $wsh.CreateShortcut($lnkPath)
    $sc.TargetPath = Join-Path $InstallDir "H-arpscan.exe"
    $sc.WorkingDirectory = $InstallDir
    $sc.IconLocation = Join-Path $InstallDir "H-arpscan.exe,0"
    $sc.Description = "H-arpscan - Layer-2 ARP Scanner by asydalwr"
    $sc.Save()
}

$npcapOk = (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll") -or (Test-Path "$env:WINDIR\System32\wpcap.dll")
Write-Host "H-arpscan installed to: $InstallDir" -ForegroundColor Green
if (-not $npcapOk) {
    Write-Warning "Npcap was not detected. Download and install Npcap from https://npcap.com/#download before scanning."
}
