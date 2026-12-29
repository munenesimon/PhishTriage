# PhishTriage setup for Windows. Run from the project folder:
#   powershell -ExecutionPolicy Bypass -File .\setup.ps1
# Creates .venv and installs the locked, hash-checked dependencies (requirements.lock). If that fails, for example
# on an unusual platform, it falls back to the version ranges in requirements*.txt, one optional package at a time.
Set-Location $PSScriptRoot
Start-Transcript -Path "$PSScriptRoot\setup_log.txt" -Force | Out-Null
$ErrorActionPreference = "Continue"

$ver = (python --version) 2>&1
Write-Host "Using: $ver"
$ok = python -c "import sys; print(int(sys.version_info >= (3, 11)))"
if ($ok -ne "1") { Write-Host "Python 3.11 or newer is required."; Stop-Transcript | Out-Null; exit 1 }

if (-not (Test-Path ".venv")) { python -m venv .venv }
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install --upgrade pip
& $py -m pip install --require-hashes --no-deps -r requirements.lock
if ($LASTEXITCODE -eq 0) {
  Write-Host "`nInstalled the locked versions (hashes checked), including all optional features."
} else {
  Write-Host "`nThe locked install failed; falling back to version ranges (not hash-checked)."
  & $py -m pip install -r requirements.txt
  if ($LASTEXITCODE -ne 0) { Write-Host "CORE INSTALL FAILED"; Stop-Transcript | Out-Null; exit 1 }
  Write-Host "`nOptional packages:"
  $results = @()
  foreach ($line in Get-Content requirements-optional.txt) {
    $spec = ($line -split "#")[0].Trim()
    if (-not $spec) { continue }
    & $py -m pip install $spec 2>&1 | Out-Null
    $status = if ($LASTEXITCODE -eq 0) { "installed" } else { "NOT installed (feature unavailable)" }
    $results += "  $spec : $status"
  }
  $results | ForEach-Object { Write-Host $_ }
}
& $py -m pip install pytest pypdf cryptography 2>&1 | Out-Null
# The isolated worker runs in a Windows AppContainer with no network access; give it read-only access to its own
# code and the interpreter (not your documents). Undo with: python -m tools.sandbox_setup --undo
& $py -m tools.sandbox_setup
& $py -m tools.sandbox_check
Write-Host "`nSetup finished. Next: .\run_tests.ps1   then   .\run.ps1"
Stop-Transcript | Out-Null
