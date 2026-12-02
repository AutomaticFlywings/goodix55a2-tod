# SPDX-License-Identifier: LGPL-2.1-or-later
#Requires -Version 5.1
<#
.SYNOPSIS
  Unseals the Goodix 27c6:55a2 TLS-PSK of YOUR OWN sensor with Windows DPAPI and
  verifies it against the MCU's PMK HMAC-SHA256 before writing psk.hex.

.DESCRIPTION
  The Windows driver (Wbdi.dll 3.1.57.310, GfSealData @ 0x18003e060) seals the
  32-byte TLS-PSK inside WUDFHost.exe (NT AUTHORITY\LOCAL SERVICE) with
  CryptProtectData(..., dwFlags=0) and stores the resulting DPAPI blob in the
  sensor MCU (Realtek tag 0xBB010002).  Only the Windows installation that paired
  the sensor can unseal it.

  Inputs (both produced on Linux by the read-only proto/gx_probe.py, which reads
  MCU tags 0xBB010002 and 0xBB020007; copy them next to this script):
    psk_sealed.bin   DPAPI blob
    probe-001.json   contains "psk_hmac_bb020007_hex" (expected PMK HMAC)

  Run once in an Administrator PowerShell on the bare-metal Windows install
  where Windows Hello is paired.  A temporary one-shot scheduled task running as
  NT AUTHORITY\LOCAL SERVICE (then SYSTEM) calls ProtectedData::Unprotect; the
  task and its working directory are removed afterwards.  The PSK is written
  to psk.hex next to this script ONLY if its PMK HMAC matches the MCU value.

  psk.hex is a secret: copy it to Linux, install it as
  /etc/goodix-55a2/psk.hex (0600 root:root), then delete the Windows copy.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\export-psk.ps1
.EXAMPLE
  .\export-psk.ps1 -SealedBlobPath D:\psk_sealed.bin -ExpectedHmacHex <64 hex chars>
#>

param(
    [switch]$Worker,
    [string]$SealedBlobPath = "",
    [string]$ProbeJson = "",
    [string]$ExpectedHmacHex = "",
    [string]$OutDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Security

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrEmpty($OutDir)) { $OutDir = $ScriptDir }
if ([string]::IsNullOrEmpty($SealedBlobPath)) { $SealedBlobPath = Join-Path $ScriptDir "psk_sealed.bin" }
if ([string]::IsNullOrEmpty($ProbeJson)) { $ProbeJson = Join-Path $ScriptDir "probe-001.json" }

$OutFile = Join-Path $OutDir "psk.hex"
$LogFile = Join-Path $OutDir "export-psk.log"

function Get-RealtekPmkHmacHex([byte[]]$Psk) {
    # Wbdi.dll pskunify.c CalculatePmk @ 0x18003d5b0 + PresetPskIsValidR @ 0x18003ed20
    # raw_pmk (68 bytes): 0x00, 0x20, 32*0x00, 0x00, 0x20, psk[0..31]
    $rawPmk = New-Object byte[] 68
    $rawPmk[1] = [byte]$Psk.Length
    $rawPmk[35] = [byte]$Psk.Length
    [Array]::Copy($Psk, 0, $rawPmk, 36, $Psk.Length)

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha256.ComputeHash($rawPmk) } finally { $sha256.Dispose() }

    $pmk64 = New-Object byte[] 64
    [Array]::Copy($digest, 0, $pmk64, 0, 32)

    $msg = New-Object byte[] 64
    for ($i = 0; $i -lt 64; $i++) { $msg[$i] = [byte](64 - $i) }

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$pmk64)
    try { $mac = $hmac.ComputeHash($msg) } finally { $hmac.Dispose() }
    return ([BitConverter]::ToString($mac) -replace "-", "").ToLowerInvariant()
}

function Try-Unprotect([byte[]]$Blob, [string]$Expected,
                       [System.Security.Cryptography.DataProtectionScope]$Scope, [string]$Label) {
    try {
        $psk = [System.Security.Cryptography.ProtectedData]::Unprotect($Blob, $null, $Scope)
    } catch {
        Add-Content -Path $LogFile -Value "[$Label/$Scope] Unprotect failed: $($_.Exception.Message)"
        return $false
    }

    if ($psk.Length -ne 32) {
        Add-Content -Path $LogFile -Value "[$Label/$Scope] Unexpected PSK length: $($psk.Length)"
        return $false
    }

    if ((Get-RealtekPmkHmacHex $psk) -ne $Expected) {
        # never log key material or values derived from a wrong candidate
        Add-Content -Path $LogFile -Value "[$Label/$Scope] PMK HMAC mismatch"
        return $false
    }

    $pskHex = ([BitConverter]::ToString($psk) -replace "-", "").ToLowerInvariant()
    [System.IO.File]::WriteAllText($OutFile, "$pskHex`n", [System.Text.Encoding]::ASCII)
    [Array]::Clear($psk, 0, $psk.Length)
    Add-Content -Path $LogFile -Value "[$Label/$Scope] SUCCESS: 32-byte PSK verified against the MCU PMK HMAC"
    return $true
}

if ($Worker) {
    $who = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    Add-Content -Path $LogFile -Value "Worker started as $who"
    $blob = [System.IO.File]::ReadAllBytes($SealedBlobPath)
    foreach ($scope in @([System.Security.Cryptography.DataProtectionScope]::CurrentUser,
                         [System.Security.Cryptography.DataProtectionScope]::LocalMachine)) {
        if (Try-Unprotect $blob $ExpectedHmacHex $scope $who) { exit 0 }
    }
    exit 1
}

# ---- Interactive launcher (run as Administrator) ----

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Please run this script in an Administrator PowerShell window."
    exit 1
}

if (-not (Test-Path $SealedBlobPath)) {
    Write-Error "Sealed blob not found: $SealedBlobPath (run proto/gx_probe.py on Linux first)"
    exit 1
}

if ([string]::IsNullOrEmpty($ExpectedHmacHex) -and (Test-Path $ProbeJson)) {
    $ExpectedHmacHex = [string]((Get-Content -Raw $ProbeJson | ConvertFrom-Json).psk_hmac_bb020007_hex)
}
$ExpectedHmacHex = $ExpectedHmacHex.Trim().ToLowerInvariant()
if ($ExpectedHmacHex -notmatch '^[0-9a-f]{64}$') {
    Write-Error "Expected PMK HMAC (64 hex chars) missing: pass -ExpectedHmacHex or provide probe-001.json"
    exit 1
}

if (Test-Path $OutFile) { Remove-Item -Force $OutFile }
Set-Content -Path $LogFile -Value "=== Goodix 27c6:55a2 PSK export ($(Get-Date -Format o)) ==="

# LocalService / SYSTEM must be able to read the inputs and write the result
$workDir = Join-Path $env:ProgramData "GoodixPskExportTmp"
New-Item -ItemType Directory -Force -Path $workDir | Out-Null
$tmpScript = Join-Path $workDir "export-psk.ps1"
$tmpBlob = Join-Path $workDir "psk_sealed.bin"
Copy-Item -Force $MyInvocation.MyCommand.Path $tmpScript
Copy-Item -Force $SealedBlobPath $tmpBlob
icacls $workDir /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M" /grant "NT AUTHORITY\SYSTEM:(OI)(CI)F" | Out-Null

$ok = $false
foreach ($acct in @("NT AUTHORITY\LOCAL SERVICE", "NT AUTHORITY\SYSTEM")) {
    $taskName = "Goodix55a2ExportPskOnce"
    Write-Host "Trying DPAPI Unprotect as $acct ..."
    try {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        $taskArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$tmpScript`" -Worker " +
                    "-SealedBlobPath `"$tmpBlob`" -ExpectedHmacHex $ExpectedHmacHex -OutDir `"$workDir`""
        $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
        $principal = New-ScheduledTaskPrincipal -UserId $acct -LogonType ServiceAccount
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            if ((Get-ScheduledTask -TaskName $taskName).State -ne "Running") { break }
        }
    } finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }

    $tmpOut = Join-Path $workDir "psk.hex"
    $tmpLog = Join-Path $workDir "export-psk.log"
    if (Test-Path $tmpLog) { Get-Content $tmpLog | Add-Content -Path $LogFile }
    if (Test-Path $tmpOut) {
        Copy-Item -Force $tmpOut $OutFile
        $ok = $true
        break
    }
}

Remove-Item -Recurse -Force $workDir -ErrorAction SilentlyContinue

if ($ok) {
    Write-Host ""
    Write-Host "SUCCESS: verified 32-byte PSK written to $OutFile" -ForegroundColor Green
    Write-Host "Install it on Linux as /etc/goodix-55a2/psk.hex (0600 root:root) and delete this copy."
    exit 0
}
Write-Host ""
Write-Host "FAILED to unseal the PSK. See $LogFile" -ForegroundColor Red
Get-Content $LogFile
exit 1
