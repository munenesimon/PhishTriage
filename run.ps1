# Starts PhishTriage on http://127.0.0.1:8501 (local only):
#   powershell -ExecutionPolicy Bypass -File .\run.ps1
Set-Location $PSScriptRoot
.\.venv\Scripts\python.exe -m streamlit run app.py
