param(
    [switch]$RotateKeys = $false
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $Root "build"
$DistDir = Join-Path $Root "dist"
$ExistingSeedHex = ""
$SeedFile = Join-Path $BuildDir "packer-build-seed.txt"
if ((-not $RotateKeys) -and (Test-Path $SeedFile)) {
    $ExistingSeedHex = (Get-Content $SeedFile -Raw).Trim()
}

Write-Host "==> [1/7] Locating JDK 17+ and MSVC x64 toolchain..." -ForegroundColor Cyan

$JdkCandidates = @(
    "C:\Program Files\Eclipse Adoptium\jdk-17.0.18.8-hotspot",
    "C:\Program Files\Java\jdk-17",
    $env:JAVA_HOME
) | Where-Object { $_ -and (Test-Path (Join-Path $_ "bin\javac.exe")) }

if ($JdkCandidates.Count -eq 0) {
    throw "No valid JDK installation found."
}
$JdkHome = $JdkCandidates[0]
$Javac = Join-Path $JdkHome "bin\javac.exe"
$Jar = Join-Path $JdkHome "bin\jar.exe"
$Java = Join-Path $JdkHome "bin\java.exe"
$Jlink = Join-Path $JdkHome "bin\jlink.exe"

$VsWhere = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
$VsPath = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $VsPath) {
    throw "MSVC C++ Build Tools not found via vswhere."
}
$VcVars64 = Join-Path $VsPath "VC\Auxiliary\Build\vcvars64.bat"

if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
New-Item -ItemType Directory -Path $BuildDir, $DistDir | Out-Null

Write-Host "==> [2/7] Building Stripped Custom Runtime Image via jlink (dist/runtime)..." -ForegroundColor Cyan
$RuntimeOut = Join-Path $DistDir "runtime"
$JlinkModules = "java.base,java.desktop,java.instrument,java.compiler,java.smartcardio,java.logging,java.sql,java.xml,java.naming,java.management,java.management.rmi,java.rmi,java.net.http,java.prefs,java.datatransfer,java.scripting,java.security.jgss,java.security.sasl,java.transaction.xa,jdk.unsupported,jdk.crypto.ec,jdk.crypto.mscapi,jdk.zipfs,jdk.charsets,jdk.localedata,jdk.httpserver,jdk.management,jdk.naming.dns,jdk.security.auth"
& $Jlink --add-modules $JlinkModules --strip-debug --no-man-pages --no-header-files --compress=2 --output $RuntimeOut
if ($LASTEXITCODE -ne 0) { throw "jlink custom runtime creation failed." }

$BundledJvmDll = Join-Path $RuntimeOut "bin\server\jvm.dll"
if (-not (Test-Path $BundledJvmDll)) {
    throw "Bundled jvm.dll not found at $BundledJvmDll"
}

Write-Host "==> [3/7] Generating White-Box Split Key & SHA-256 Pinned JVM Header..." -ForegroundColor Cyan
$Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$ShareB = New-Object byte[] 32
if ($ExistingSeedHex.Length -eq 64) {
    for ($i = 0; $i -lt 32; $i++) {
        $ShareB[$i] = [Convert]::ToByte($ExistingSeedHex.Substring($i * 2, 2), 16)
    }
    Write-Host "    Preserving existing build seed so previously packed .p4jx archives remain valid."
} else {
    $Rng.GetBytes($ShareB)
}
$S1 = New-Object byte[] 32
$S2 = New-Object byte[] 32
$S3 = New-Object byte[] 32
$M0 = New-Object byte[] 32
$Rng.GetBytes($S1)
$Rng.GetBytes($S2)
$Rng.GetBytes($S3)
$Rng.GetBytes($M0)

$S0 = New-Object byte[] 32
for ($i = 0; $i -lt 32; $i++) {
    $b = ($S2[$i] + $S3[$i]) -band 0xFF
    $t = $ShareB[$i] -bxor $b
    # rotr8($t, 3) inverses rotl8(a, 3)
    $a = (($t -shr 3) -bor (($t -shl 5) -band 0xFF)) -band 0xFF
    $S0[$i] = [byte]($a -bxor $S1[$i])
}

$Sha256 = [System.Security.Cryptography.SHA256]::Create()
$JvmHashBytes = $Sha256.ComputeHash([System.IO.File]::ReadAllBytes($BundledJvmDll))
$M1 = New-Object byte[] 32
for ($i = 0; $i -lt 32; $i++) {
    $M1[$i] = [byte]($JvmHashBytes[$i] -bxor $M0[$i])
}

function Format-CppByteArray([byte[]]$arr) {
    return ($arr | ForEach-Object { "0x{0:X2}u" -f $_ }) -join ", "
}

$SecretsHeader = @"
#pragma once
#include <cstdint>

namespace p4j {
namespace detail {

constexpr bool JVM_PIN_ACTIVE = true;

constexpr uint8_t EMBED_S0[32] = { $(Format-CppByteArray $S0) };
constexpr uint8_t EMBED_S1[32] = { $(Format-CppByteArray $S1) };
constexpr uint8_t EMBED_S2[32] = { $(Format-CppByteArray $S2) };
constexpr uint8_t EMBED_S3[32] = { $(Format-CppByteArray $S3) };

constexpr uint8_t JVM_HASH_M0[32] = { $(Format-CppByteArray $M0) };
constexpr uint8_t JVM_HASH_M1[32] = { $(Format-CppByteArray $M1) };

} // namespace detail
} // namespace p4j
"@

Set-Content -Path (Join-Path $BuildDir "p4j_build_secrets.h") -Value $SecretsHeader -Encoding ASCII
$ShareBHex = ([System.BitConverter]::ToString($ShareB)).Replace("-", "").ToLowerInvariant()
# Save developer build seed only in build/ (never in dist/) so user can pack additional JARs
Set-Content -Path (Join-Path $BuildDir "packer-build-seed.txt") -Value $ShareBHex -NoNewline -Encoding ASCII

Write-Host "==> [4/7] Compiling P4J Runtime SDK & Packer CLI..." -ForegroundColor Cyan
$SdkClasses = Join-Path $BuildDir "sdk-classes"
New-Item -ItemType Directory -Path $SdkClasses | Out-Null
$SdkSources = Get-ChildItem -Path (Join-Path $Root "sdk\src") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& $Javac --release 17 -d $SdkClasses $SdkSources
if ($LASTEXITCODE -ne 0) { throw "SDK compilation failed." }

$SdkJar = Join-Path $DistDir "p4j-sdk.jar"
& $Jar --create --file $SdkJar -C $SdkClasses .
if ($LASTEXITCODE -ne 0) { throw "SDK jar creation failed." }

$PackerClasses = Join-Path $BuildDir "packer-classes"
New-Item -ItemType Directory -Path $PackerClasses | Out-Null
$PackerSources = Get-ChildItem -Path (Join-Path $Root "packer\src") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& $Javac --release 17 -d $PackerClasses $PackerSources
if ($LASTEXITCODE -ne 0) { throw "Packer compilation failed." }

$PackerJar = Join-Path $BuildDir "p4j-packer.jar"
& $Jar --create --file $PackerJar --main-class io.p4j.packer.P4JPacker -C $PackerClasses .
if ($LASTEXITCODE -ne 0) { throw "Packer jar creation failed." }

Write-Host "==> [5/7] Compiling Hardened Native C++17 Engine (p4j_core.dll & p4j-launcher.exe)..." -ForegroundColor Cyan
$NativeInc = Join-Path $Root "native\include"
$NativeSrc = Join-Path $Root "native\src"
$JniInc = Join-Path $JdkHome "include"
$JniWinInc = Join-Path $JdkHome "include\win32"
$ObjDir = Join-Path $BuildDir "native-obj"
New-Item -ItemType Directory -Path $ObjDir | Out-Null

$CompileCmd = @"
call "$VcVars64" >nul
if errorlevel 1 exit /b 1
cl.exe /nologo /O2 /EHsc /std:c++17 /W4 /MD /LD ^
    /I"$NativeInc" /I"$BuildDir" /I"$JniInc" /I"$JniWinInc" ^
    "$NativeSrc\p4j_agent.cpp" "$NativeSrc\p4j_crypto.cpp" "$NativeSrc\p4j_antidebug.cpp" ^
    /Fo"$ObjDir\\" /Fe"$DistDir\p4j_core.dll" ^
    /link bcrypt.lib /IMPLIB:"$ObjDir\p4j_core.lib"
if errorlevel 1 exit /b 1
cl.exe /nologo /O2 /EHsc /std:c++17 /W4 /MD ^
    /I"$NativeInc" /I"$BuildDir" /I"$JniInc" /I"$JniWinInc" ^
    "$NativeSrc\p4j_launcher.cpp" "$NativeSrc\p4j_crypto.cpp" "$NativeSrc\p4j_antidebug.cpp" ^
    /Fo"$ObjDir\\" /Fe"$DistDir\p4j-launcher.exe" ^
    /link bcrypt.lib
if errorlevel 1 exit /b 1
"@

$BatFile = Join-Path $BuildDir "compile_native.bat"
Set-Content -Path $BatFile -Value $CompileCmd -Encoding ASCII
& cmd.exe /c "`"$BatFile`""
if ($LASTEXITCODE -ne 0) { throw "Native C++ compilation failed." }

Get-ChildItem -Path $DistDir -Include "*.exp","*.lib" -Recurse | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "==> [6/7] Compiling & Packing Sample App (Zero-Annotation Auto-Hollowing)..." -ForegroundColor Cyan
$AppClasses = Join-Path $BuildDir "app-classes"
New-Item -ItemType Directory -Path $AppClasses | Out-Null
$AppSources = Get-ChildItem -Path (Join-Path $Root "sample-app\src") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& $Javac --release 17 -g -cp $SdkJar -d $AppClasses $AppSources
if ($LASTEXITCODE -ne 0) { throw "Sample app compilation failed." }

Copy-Item -Path (Join-Path $Root "sample-app\resources\*") -Destination $AppClasses -Recurse -Force
$UnprotectedJar = Join-Path $BuildDir "sample-app-unprotected.jar"
& $Jar --create --file $UnprotectedJar --main-class com.acme.vault.Main -C $AppClasses .

& $Java -jar $PackerJar `
    --input $UnprotectedJar `
    --output (Join-Path $DistDir "app.p4jx") `
    --embedded-seed $ShareBHex `
    --pin-jvm $BundledJvmDll
if ($LASTEXITCODE -ne 0) { throw "P4JPacker failed on sample-app." }

Write-Host "==> [7/7] Building & Packing Spring Boot Fat JAR Fixture (BOOT-INF/classes + BOOT-INF/lib)..." -ForegroundColor Cyan
$FatWork = Join-Path $BuildDir "fatjar-staging"
$LibPayClasses = Join-Path $BuildDir "fat-lib-payment"
$LibAudClasses = Join-Path $BuildDir "fat-lib-audit"
$BootAppClasses = Join-Path $FatWork "BOOT-INF\classes"
$BootInfLib = Join-Path $FatWork "BOOT-INF\lib"
New-Item -ItemType Directory -Path $LibPayClasses, $LibAudClasses, $BootAppClasses, $BootInfLib | Out-Null

# Compile nested library 1 (lib-payment.jar) with AutoConfiguration.imports
& $Javac --release 17 -d $LibPayClasses (Join-Path $Root "sample-fatjar\lib-payment\src\org\example\payment\PaymentGatewayPlugin.java")
$MetaPay = Join-Path $LibPayClasses "META-INF\spring"
New-Item -ItemType Directory -Path $MetaPay -Force | Out-Null
Set-Content -Path (Join-Path $MetaPay "org.springframework.boot.autoconfigure.AutoConfiguration.imports") -Value "org.example.payment.PaymentGatewayPlugin" -Encoding ASCII
& $Jar --create --file (Join-Path $BootInfLib "lib-payment.jar") -C $LibPayClasses .

# Compile nested library 2 (lib-audit.jar) with AutoConfiguration.imports
& $Javac --release 17 -d $LibAudClasses (Join-Path $Root "sample-fatjar\lib-audit\src\org\example\audit\AuditTrailPlugin.java")
$MetaAud = Join-Path $LibAudClasses "META-INF\spring"
New-Item -ItemType Directory -Path $MetaAud -Force | Out-Null
Set-Content -Path (Join-Path $MetaAud "org.springframework.boot.autoconfigure.AutoConfiguration.imports") -Value "org.example.audit.AuditTrailPlugin" -Encoding ASCII
& $Jar --create --file (Join-Path $BootInfLib "lib-audit.jar") -C $LibAudClasses .

# Compile BOOT-INF/classes application against the nested libs
$CpFat = "$LibPayClasses;$LibAudClasses"
& $Javac --release 17 -cp $CpFat -d $BootAppClasses (Join-Path $Root "sample-fatjar\boot-app\src\com\acme\bootapp\BootApplication.java")
Set-Content -Path (Join-Path $BootAppClasses "application.properties") -Value "spring.application.name=acme-enterprise-boot" -Encoding ASCII

# Assemble Spring Boot layout Fat JAR with Start-Class manifest
$ManifestFile = Join-Path $BuildDir "fat-manifest.mf"
$ManifestContent = @"
Manifest-Version: 1.0
Main-Class: org.springframework.boot.loader.launch.JarLauncher
Start-Class: com.acme.bootapp.BootApplication
Spring-Boot-Classes: BOOT-INF/classes/
Spring-Boot-Lib: BOOT-INF/lib/

"@
Set-Content -Path $ManifestFile -Value $ManifestContent -Encoding ASCII

$FatJarPath = Join-Path $BuildDir "spring-style-fat.jar"
& $Jar --create --file $FatJarPath --manifest $ManifestFile -C $FatWork .
if ($LASTEXITCODE -ne 0) { throw "Fat JAR creation failed." }

& $Java -jar $PackerJar `
    --input $FatJarPath `
    --output (Join-Path $BuildDir "bootapp.p4jx") `
    --embedded-seed $ShareBHex `
    --pin-jvm $BundledJvmDll
if ($LASTEXITCODE -ne 0) { throw "P4JPacker failed on Spring Boot Fat JAR." }

# Create clean Protector4J-style run.bat (zero external key file needed!)
$RunBat = @"
@echo off
setlocal
set "DIR=%~dp0"
"%DIR%p4j-launcher.exe" --archive "%DIR%app.p4jx" -- %*
exit /b %ERRORLEVEL%
"@
Set-Content -Path (Join-Path $DistDir "run.bat") -Value $RunBat -Encoding ASCII

Write-Host "`nBUILD SUCCEEDED! Hardened distribution package ready at: $DistDir" -ForegroundColor Green
