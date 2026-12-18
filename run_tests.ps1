# Runs the test suite and saves the output (UTF-8) to run_tests_output.txt:
#   powershell -ExecutionPolicy Bypass -File .\run_tests.ps1
Set-Location $PSScriptRoot
$py = ".\.venv\Scripts\python.exe"
$lines = & {
  "Python: $(& $py --version)"
  "Date: $(Get-Date -Format s)"
  & $py -m pip list --format=freeze 2>$null | Select-String -Pattern "^(sqlalchemy|streamlit|reportlab|tldextract|requests|dkimpy|dnspython|keyring|yara-python|pytest|pypdf|cryptography|geoip2|maxminddb)=="
  ""
  & $py -m pytest -q --durations=10 2>&1 | ForEach-Object { "$_" }
}
$text = ($lines | Out-String)
Write-Host $text
[System.IO.File]::WriteAllText("$PSScriptRoot\run_tests_output.txt", $text, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Output saved to run_tests_output.txt"
