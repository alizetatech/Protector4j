param(
    [Parameter(Mandatory = $true)]
    [string]$InputJar,

    [Parameter(Mandatory = $true)]
    [string]$OutputDir,

    [string]$MainClass = ""
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $Root "build"
$DistDir = Join-Path $Root "dist"
$PackerJar = Join-Path $BuildDir "p4j-packer.jar"
$SeedFile = Join-Path $BuildDir "packer-build-seed.txt"
$BundledJvmDll = Join-Path $DistDir "runtime\bin\server\jvm.dll"

if (-not (Test-Path $PackerJar) -or -not (Test-Path $SeedFile) -or -not (Test-Path $BundledJvmDll)) {
    Write-Host "Toolchain artifacts not built yet. Running scripts\build.ps1 first..." -ForegroundColor Yellow
    & (Join-Path $PSScriptRoot "build.ps1")
}

$Java = "C:\Program Files\Eclipse Adoptium\jdk-17.0.18.8-hotspot\bin\java.exe"
if (-not (Test-Path $Java)) { $Java = "java" }

$SeedHex = (Get-Content $SeedFile -Raw).Trim()
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# Copy native runtime, stripped JRE, SDK stub, and launcher script
Copy-Item (Join-Path $DistDir "p4j-launcher.exe") $OutputDir -Force
Copy-Item (Join-Path $DistDir "p4j_core.dll") $OutputDir -Force
Copy-Item (Join-Path $DistDir "p4j-sdk.jar") $OutputDir -Force
Copy-Item (Join-Path $DistDir "run.bat") $OutputDir -Force
$TargetRuntime = Join-Path $OutputDir "runtime"
if (Test-Path $TargetRuntime) {
    Remove-Item $TargetRuntime -Recurse -Force
}
Copy-Item (Join-Path $DistDir "runtime") $TargetRuntime -Recurse -Force

$PackArgs = @(
    "-jar", $PackerJar,
    "--input", (Resolve-Path $InputJar).Path,
    "--output", (Join-Path $OutputDir "app.p4jx"),
    "--embedded-seed", $SeedHex,
    "--pin-jvm", (Join-Path $OutputDir "runtime\bin\server\jvm.dll")
)
if ($MainClass -ne "") {
    $PackArgs += @("--main-class", $MainClass)
}

& $Java -Xmx2g @PackArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed packing $InputJar"
}

Write-Host "`nProtected standalone distribution created at: $OutputDir" -ForegroundColor Green
Write-Host "Run it via: $(Join-Path $OutputDir 'run.bat')" -ForegroundColor Cyan
