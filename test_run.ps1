# Automated GhostAudit Rust test on 127.0.0.1/32
# - Back up and restore config.json
# - Launch the executable, wait for a report, and verify devices/checks/PDF
# - Stop the process and remove test logs/reports

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $dir

$exe = Join-Path $dir "GhostAudit Rust.exe"
$configPath = Join-Path $dir "config.json"
$backup = Join-Path $dir "config.test-backup.json"
$logsDir = Join-Path $dir "logs"
$reportsDir = Join-Path $dir "reports"

if (-not (Test-Path $exe)) { throw "Executable not found: $exe" }

# 1. Back up the configuration
Copy-Item $configPath $backup -Force

# 2. Set up a local-only test configuration
$testConfig = [ordered]@{
    rete = "127.0.0.1/32"
    porte = "21,22,23,80,139,443,445,3389,8080"
    nmap_options = "-sV -O -T5"
    modalita_scan = "vecchia"
    auto_start = $true
    autorizzato = $false
    porte_extra = @()
    pausa_scenari = 0.2
    telegram_token = ""
    telegram_chat_id = ""
}
$testConfig | ConvertTo-Json | Set-Content -Path $configPath -Encoding UTF8

# 3. Remove previous test logs and reports
foreach ($d in @($logsDir, $reportsDir)) {
    if (Test-Path $d) { Remove-Item $d -Recurse -Force }
}

Write-Host "[*] Starting GhostAudit Rust (127.0.0.1/32 test)..."
$proc = Start-Process -FilePath $exe -PassThru
Write-Host "[i] Process ID: $($proc.Id)"

# 4. Wait for the PDF report (up to 120 seconds)
$pdf = $null
$deadline = (Get-Date).AddSeconds(120)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $reportsDir) {
        $found = Get-ChildItem $reportsDir -Filter "*.pdf" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $pdf = $found; break }
    }
    if ($proc.HasExited) { break }
    Start-Sleep -Milliseconds 500
}

# 5. Stop the GUI process
Start-Sleep -Milliseconds 800
if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }

# 6. Verify test results
$ok = $true
Write-Host "`n=== VERIFICATION ==="

$risultati = Get-ChildItem $logsDir -Filter "risultati_*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($risultati) {
    $json = Get-Content $risultati.FullName -Raw | ConvertFrom-Json
    $nDev = @($json.dispositivi).Count
    $nScen = @($json.scenari).Count
    Write-Host "[i] Results file: $($risultati.Name)"
    Write-Host "[i] Devices: $nDev"
    Write-Host "[i] Checks: $nScen"
    if ($nDev -eq 1) { Write-Host "[OK] 1 device found" } else { Write-Host "[FAIL] Expected 1 device, found $nDev"; $ok = $false }
    if ($nScen -eq 4) { Write-Host "[OK] 4 checks completed" } else { Write-Host "[FAIL] Expected 4 checks, found $nScen"; $ok = $false }
} else {
    Write-Host "[FAIL] No risultati_*.json file was created"; $ok = $false
}

$log = Get-ChildItem $logsDir -Filter "audit_*.log" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($log) { Write-Host "[OK] Log found: $($log.Name) ($($log.Length) bytes)" } else { Write-Host "[FAIL] Log file is missing"; $ok = $false }

if ($pdf) {
    $len = $pdf.Length
    $bytes = [System.IO.File]::ReadAllBytes($pdf.FullName)
    $head = [System.Text.Encoding]::ASCII.GetString($bytes[0..4])
    Write-Host "[i] PDF: $($pdf.Name) - $len bytes - header: '$head'"
    if ($head -eq "%PDF-") { Write-Host "[OK] PDF has a valid header" } else { Write-Host "[FAIL] PDF is invalid"; $ok = $false }
    if ($len -gt 1024) { Write-Host "[OK] PDF is larger than 1 KB" } else { Write-Host "[FAIL] PDF is too small"; $ok = $false }
} else {
    Write-Host "[FAIL] No PDF was generated"; $ok = $false
}

# Confirm the legacy mode and scan completion messages
if ($log) {
    $content = Get-Content $log.FullName -Raw
    if ($content -match "LEGACY") { Write-Host "[OK] Legacy mode was used" }
    if ($content -match "Scan complete") { Write-Host "[OK] Scan completion message found" }
    if ($content -match "AUTO-START") { Write-Host "[OK] AUTO-START warning was recorded" }
}

Write-Host "`n=== CLEANUP ==="
if (Test-Path $backup) { Copy-Item $backup $configPath -Force; Remove-Item $backup -Force }
foreach ($d in @($logsDir, $reportsDir)) {
    if (Test-Path $d) { Remove-Item $d -Recurse -Force }
}
Write-Host "[OK] Configuration restored; test logs/reports removed"

if ($ok) { Write-Host "`nRESULT: TEST PASSED"; exit 0 } else { Write-Host "`nRESULT: TEST FAILED"; exit 1 }
