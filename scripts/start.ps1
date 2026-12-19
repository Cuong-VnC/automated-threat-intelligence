$ErrorActionPreference='Stop'
Set-Location "$PSScriptRoot/.."
$python=Join-Path (Get-Location) '.venv/Scripts/python.exe'
if(!(Test-Path -LiteralPath $python)){
    & py -3.11 -m venv .venv
    if($LASTEXITCODE){throw 'Python 3.11 is required.'}
}
& $python -c 'import streamlit,jsonschema,dotenv,requests'
if($LASTEXITCODE){
    & $python -m pip install -r requirements.txt
    if($LASTEXITCODE){throw 'Could not install dependencies.'}
}
& $python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8502
