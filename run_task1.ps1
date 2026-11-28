param([switch]$UI)
$ErrorActionPreference='Stop'
$python=Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (!(Test-Path $python)) { throw 'Create .venv and install requirements first; see README_CN.md.' }
Set-Location $PSScriptRoot
& $python src/kevkg.py build
if ($LASTEXITCODE) { throw 'Build failed' }
& $python -m pytest -q
if ($LASTEXITCODE) { throw 'Tests failed' }
if ($UI) { & $python -m streamlit run src/app.py }
