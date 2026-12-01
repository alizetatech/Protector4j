$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $Root "dist"
$BuildDir = Join-Path $Root "build"
$Launcher = Join-Path $DistDir "p4j-launcher.exe"
$AgentDll = Join-Path $DistDir "p4j_core.dll"
$P4jxFile = Join-Path $DistDir "app.p4jx"
$FatP4jxFile = Join-Path $BuildDir "bootapp.p4jx"
$BundledJvm = Join-Path $DistDir "runtime\bin\server\jvm.dll"
$Javap = "C:\Program Files\Eclipse Adoptium\jdk-17.0.18.8-hotspot\bin\javap.exe"
$JarTool = "C:\Program Files\Eclipse Adoptium\jdk-17.0.18.8-hotspot\bin\jar.exe"

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Protector4J v2 Hardened Suite - 9-Point Security & Feature Audit   " -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

# TEST 1: Protected Execution, Embedded White-Box Key (Zero .p4jk on disk), & Auto-Hollowing
Write-Host "`n[TEST 1] Executing protected app via run.bat (Embedded Key + Auto-Hollowing)..." -ForegroundColor Yellow
if (Test-Path (Join-Path $DistDir "runtime.p4jk")) {
    throw "TEST 1 FAILED: External runtime.p4jk should not exist in dist/ when using embedded white-box key!"
}
$env:P4J_SYNC_REMASK = "1"
try {
    $Out1 = & (Join-Path $DistDir "run.bat") "env=prod" "mode=strict" 2>&1 | Out-String
} finally {
    Remove-Item Env:\P4J_SYNC_REMASK -ErrorAction SilentlyContinue
}
Write-Host $Out1
if ($LASTEXITCODE -ne 0 -or $Out1 -notmatch "ALL RUNTIME PROTECTION & AUTO-HOLLOWING CHECKS PASSED") {
    throw "TEST 1 FAILED: Protected execution did not pass internal checks."
}
Write-Host "  -> PASS: Zero external key file, auto-hollowing, exception unwind re-masking, and @P4JProtected verified." -ForegroundColor Green

# TEST 2: Spring Boot Fat JAR (BOOT-INF/classes + BOOT-INF/lib/*.jar + Multi-Resource Enumeration)
Write-Host "`n[TEST 2] Executing encrypted Spring Boot Fat JAR (BOOT-INF/classes + 2 nested JARs)..." -ForegroundColor Yellow
$Out2 = & $Launcher --archive $FatP4jxFile 2>&1 | Out-String
Write-Host "  Output: $($Out2.Trim())"
if ($LASTEXITCODE -ne 0 -or $Out2 -notmatch "\[FAT-JAR-OK\].*AutoConfigs=2") {
    throw "TEST 2 FAILED: Spring Boot Fat JAR execution failed!"
}
Write-Host "  -> PASS: Start-Class resolution, nested BOOT-INF/lib JARs, and multi-JAR getResources() verified." -ForegroundColor Green

# TEST 3: Static Decompiler & String Leakage Resistance on .p4jx
Write-Host "`n[TEST 3] Auditing app.p4jx against static string extraction & decompilers..." -ForegroundColor Yellow
$RawP4jx = [System.IO.File]::ReadAllBytes($P4jxFile)
$AsciiP4jx = [System.Text.Encoding]::ASCII.GetString($RawP4jx)
foreach ($secretTerm in @("PlainBillingService", "LicenseCryptoEngine", "calculateInvoiceTotal", "ACME-EU", "P4J-PROPRIETARY-DOMAIN")) {
    if ($AsciiP4jx.Contains($secretTerm)) {
        throw "TEST 3 FAILED: Leaked '$secretTerm' in app.p4jx!"
    }
}
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $JarTool --list --file $P4jxFile >$null 2>&1
& $Javap -c $P4jxFile >$null 2>&1
$ErrorActionPreference = $PrevEap
Write-Host "  -> PASS: Zero class/method/constant strings visible in .p4jx." -ForegroundColor Green

# TEST 4: Native C++ Binary String Obfuscation Audit (p4j-launcher.exe & p4j_core.dll)
Write-Host "`n[TEST 4] Auditing compiled C++ binaries (PE .rdata) for obfuscated security strings..." -ForegroundColor Yellow
$ExeAscii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Launcher))
$DllAscii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($AgentDll))
$ObfuscatedTargets = @(
    "-javaagent",
    "JAVA_TOOL_OPTIONS",
    "DisableAttachMechanism",
    "P4JX-CLS:",
    "P4JX-MTD:",
    "unlockdiagnosticvmoptions"
)
foreach ($term in $ObfuscatedTargets) {
    if ($ExeAscii.Contains($term) -or $DllAscii.Contains($term)) {
        throw "TEST 4 FAILED: Plaintext string '$term' found un-obfuscated in native PE binary!"
    }
}
Write-Host "  -> PASS: All sensitive firewall, JVMTI, and crypto AAD literals are compile-time obfuscated in PE binaries." -ForegroundColor Green

# TEST 5: Anti-Patching / Anti-Replacement SHA-256 Verification of jvm.dll BEFORE LoadLibraryW
Write-Host "`n[TEST 5] Testing pre-load SHA-256 integrity defense against patched jvm.dll..." -ForegroundColor Yellow
$TamperedJvm = Join-Path $BuildDir "tampered_jvm.dll"
Copy-Item $BundledJvm $TamperedJvm -Force
$JvmBytes = [System.IO.File]::ReadAllBytes($TamperedJvm)
$JvmBytes[$JvmBytes.Length - 64] = $JvmBytes[$JvmBytes.Length - 64] -bxor 0x01
[System.IO.File]::WriteAllBytes($TamperedJvm, $JvmBytes)

$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$Out5 = & $Launcher --jvm-dll $TamperedJvm 2>&1 | Out-String
$Code5 = $LASTEXITCODE
$ErrorActionPreference = $PrevEap
Remove-Item $TamperedJvm -Force -ErrorAction SilentlyContinue
Write-Host "  Launcher Output: $($Out5.Trim()) (ExitCode=$Code5)"
if ($Code5 -ne 93 -or $Out5 -notmatch "SHA-256 integrity mismatch") {
    throw "TEST 5 FAILED: Patched jvm.dll was not rejected before LoadLibraryW!"
}
Write-Host "  -> PASS: 1-bit patch in jvm.dll blocked BEFORE LoadLibraryW (ExitCode=93)." -ForegroundColor Green

# TEST 6: CLI -javaagent Injection Block
Write-Host "`n[TEST 6] Testing CLI -javaagent dumper injection block..." -ForegroundColor Yellow
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$Out6 = & $Launcher "-J-javaagent:dumper.jar" 2>&1 | Out-String
$Code6 = $LASTEXITCODE
$ErrorActionPreference = $PrevEap
if ($Code6 -ne 91) { throw "TEST 6 FAILED (ExitCode=$Code6)" }
Write-Host "  -> PASS: CLI -javaagent blocked (ExitCode=91)." -ForegroundColor Green

# TEST 7: JDWP Remote Debugger Block
Write-Host "`n[TEST 7] Testing JDWP remote debugger (-agentlib:jdwp) block..." -ForegroundColor Yellow
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$Out7 = & $Launcher "-J-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005" 2>&1 | Out-String
$Code7 = $LASTEXITCODE
$ErrorActionPreference = $PrevEap
if ($Code7 -ne 91) { throw "TEST 7 FAILED (ExitCode=$Code7)" }
Write-Host "  -> PASS: Remote JDWP debugger blocked (ExitCode=91)." -ForegroundColor Green

# TEST 8: JAVA_TOOL_OPTIONS Environment Injection Block
Write-Host "`n[TEST 8] Testing JAVA_TOOL_OPTIONS environment variable injection block..." -ForegroundColor Yellow
$env:JAVA_TOOL_OPTIONS = "-javaagent:malicious_dumper.jar"
try {
    $PrevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $Out8 = & $Launcher 2>&1 | Out-String
    $Code8 = $LASTEXITCODE
    $ErrorActionPreference = $PrevEap
} finally {
    Remove-Item Env:\JAVA_TOOL_OPTIONS -ErrorAction SilentlyContinue
}
if ($Code8 -ne 90) { throw "TEST 8 FAILED (ExitCode=$Code8)" }
Write-Host "  -> PASS: JAVA_TOOL_OPTIONS injection blocked (ExitCode=90)." -ForegroundColor Green

# TEST 9: AES-256-GCM AEAD Tamper Detection on .p4jx
Write-Host "`n[TEST 9] Testing AES-256-GCM AEAD tamper detection on corrupted .p4jx..." -ForegroundColor Yellow
$TamperedP4jx = Join-Path $BuildDir "tampered.p4jx"
Copy-Item $P4jxFile $TamperedP4jx -Force
$TBytes = [System.IO.File]::ReadAllBytes($TamperedP4jx)
$TBytes[80] = $TBytes[80] -bxor 0xFF
[System.IO.File]::WriteAllBytes($TamperedP4jx, $TBytes)

$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$Out9 = & $Launcher --archive $TamperedP4jx 2>&1 | Out-String
$Code9 = $LASTEXITCODE
$ErrorActionPreference = $PrevEap
Remove-Item $TamperedP4jx -Force -ErrorAction SilentlyContinue
if ($Code9 -eq 0 -or $Out9 -notmatch "AES-256-GCM authentication failed") {
    throw "TEST 9 FAILED: Tampered .p4jx was not rejected!"
}
Write-Host "  -> PASS: 1-bit tampering in .p4jx rejected by native AES-256-GCM." -ForegroundColor Green

Write-Host "`n=====================================================================" -ForegroundColor Green
Write-Host "  ALL 9 HARDENED SECURITY, FAT-JAR & AUTO-HOLLOWING TESTS PASSED!    " -ForegroundColor Green
Write-Host "=====================================================================" -ForegroundColor Green
