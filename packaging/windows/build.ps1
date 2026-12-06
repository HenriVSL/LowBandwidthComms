<#
.SYNOPSIS
  Build the Windows release: dist\LBC\ (LBC.exe + lbc-cli.exe) and dist\LBC-windows-x64.zip.

.DESCRIPTION
  1. Creates a venv (build\venv-win) with Python 3.13 and installs LBC + PyInstaller.
  2. Stages libcodec2.dll and the mingw runtime DLLs it needs in build\bundle-libs, taken
     from an MSYS2 UCRT64 installation (installing mingw-w64-ucrt-x86_64-codec2 with pacman if
     it is missing) or from -Codec2Dir.
  3. Runs PyInstaller on packaging\windows\lbc.spec.
  4. Checks the result (lbc-cli.exe info --require-codec2) and zips it.

  Run from any directory:  powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1

.PARAMETER Python
  Python launcher command for the venv, default "py -3.13" (falls back to "python").
.PARAMETER Msys2Root
  MSYS2 root directory (default: $env:MSYS2_ROOT, else C:\msys64).
.PARAMETER Codec2Dir
  Directory holding libcodec2.dll and its dependency DLLs; skips MSYS2 entirely.
.PARAMETER NoCodec2
  Build without voice (chat only).
#>
[CmdletBinding()]
param(
    [string]$Python = "",
    [string]$Msys2Root = "",
    [string]$Codec2Dir = "",
    [switch]$NoCodec2
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Build = Join-Path $Root "build"
$Dist = Join-Path $Root "dist"
$Venv = Join-Path $Build "venv-win"
$Libs = Join-Path $Build "bundle-libs"
$Zip = Join-Path $Dist "LBC-windows-x64.zip"

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    Write-Host "> $Exe $($Arguments -join ' ')"
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with exit code $LASTEXITCODE" }
}

# --- 1. venv -------------------------------------------------------------------------
if (-not $Python) {
    if (Get-Command py -ErrorAction SilentlyContinue) { $Python = "py -3.13" } else { $Python = "python" }
}
$pyParts = $Python -split " "
$pyExe = $pyParts[0]
$pyArgs = @()
if ($pyParts.Count -gt 1) { $pyArgs = $pyParts[1..($pyParts.Count - 1)] }

New-Item -ItemType Directory -Force -Path $Build, $Dist | Out-Null
if (-not (Test-Path (Join-Path $Venv "Scripts\python.exe"))) {
    Invoke-Checked $pyExe ($pyArgs + @("-m", "venv", $Venv))
}
$VPy = Join-Path $Venv "Scripts\python.exe"
Invoke-Checked $VPy @("-m", "pip", "install", "--disable-pip-version-check", "--upgrade", "pip")
Invoke-Checked $VPy @("-m", "pip", "install", "--disable-pip-version-check", $Root, "pyinstaller>=6.10", "pefile")
& $VPy -c "import sys; print('venv Python', sys.version)"

# --- 2. codec2 DLLs ------------------------------------------------------------------
if (Test-Path $Libs) { Remove-Item -Recurse -Force $Libs }
$bundle = $null
if (-not $NoCodec2) {
    if ($Codec2Dir) {
        $bin = (Resolve-Path $Codec2Dir).Path
    } else {
        if (-not $Msys2Root) { $Msys2Root = if ($env:MSYS2_ROOT) { $env:MSYS2_ROOT } else { "C:\msys64" } }
        $bin = Join-Path $Msys2Root "ucrt64\bin"
        if (-not (Test-Path (Join-Path $bin "libcodec2.dll"))) {
            $bash = Join-Path $Msys2Root "usr\bin\bash.exe"
            if (-not (Test-Path $bash)) {
                throw "MSYS2 not found at $Msys2Root (install it from https://www.msys2.org/, pass -Msys2Root, -Codec2Dir, or -NoCodec2)"
            }
            Write-Host "Installing mingw-w64-ucrt-x86_64-codec2 with MSYS2 pacman..."
            Invoke-Checked $bash @("-lc", "pacman -S --noconfirm --needed mingw-w64-ucrt-x86_64-codec2")
        }
    }
    $codec2 = Get-ChildItem -Path $bin -Filter "libcodec2*.dll" | Select-Object -First 1
    if (-not $codec2) { throw "libcodec2*.dll not found in $bin" }
    Write-Host "Collecting $($codec2.Name) and its dependencies from $bin"
    Invoke-Checked $VPy @((Join-Path $PSScriptRoot "collect_dlls.py"), "--search", $bin, "--dest", $Libs, $codec2.FullName)
    if ($codec2.Name -ne "libcodec2.dll") {
        Copy-Item (Join-Path $Libs $codec2.Name) (Join-Path $Libs "libcodec2.dll")
    }
    $bundle = $Libs
}

# --- 3. PyInstaller ------------------------------------------------------------------
$out = Join-Path $Dist "LBC"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
if ($bundle) { $env:LBC_BUNDLE_LIBS = $bundle } else { Remove-Item Env:LBC_BUNDLE_LIBS -ErrorAction SilentlyContinue }
Invoke-Checked $VPy @("-m", "PyInstaller", "--noconfirm", "--clean",
    "--distpath", $Dist, "--workpath", (Join-Path $Build "pyinstaller"),
    (Join-Path $PSScriptRoot "lbc.spec"))

# --- 4. check + zip ------------------------------------------------------------------
foreach ($exe in @("LBC.exe", "lbc-cli.exe")) {
    if (-not (Test-Path (Join-Path $out $exe))) { throw "$exe missing from $out" }
}
if (-not (Test-Path (Join-Path $out "_internal\lbc\web\index.html"))) { throw "lbc\web not bundled" }
$cli = Join-Path $out "lbc-cli.exe"
Invoke-Checked $cli @("--help")
$env:LBC_CONFIG_DIR = Join-Path $Build "smoke-config"   # don't touch the real %APPDATA%\lbc
try {
    if ($bundle) { Invoke-Checked $cli @("info", "--require-codec2") } else { Invoke-Checked $cli @("info") }
} finally {
    Remove-Item Env:LBC_CONFIG_DIR -ErrorAction SilentlyContinue
}

if (Test-Path $Zip) { Remove-Item -Force $Zip }
Compress-Archive -Path $out -DestinationPath $Zip -CompressionLevel Optimal
$size = [math]::Round((Get-Item $Zip).Length / 1MB, 1)
Write-Host "Built $Zip ($size MB)"
