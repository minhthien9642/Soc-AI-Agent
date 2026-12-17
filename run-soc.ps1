param(
    [int]$Port = 8000,
    [switch]$Acceptance
)

$ErrorActionPreference = 'Stop'
$runtimePython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$runtimeScript = Join-Path $PSScriptRoot 'scripts\run_soc_runtime.py'
$viewerIndex = Join-Path $PSScriptRoot 'viewer\dist\index.html'

if (-not (Test-Path -LiteralPath $runtimePython)) {
    throw 'Missing .venv. Install the runtime dependencies before starting the server.'
}
if (-not (Test-Path -LiteralPath $viewerIndex)) {
    throw 'Viewer is not built. Run npm install and npm run build inside viewer/ first.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    & $runtimePython $runtimeScript --bootstrap
    if ($LASTEXITCODE -ne 0) { throw 'Local SOC key configuration failed.' }
    Write-Host "SOC viewer: http://127.0.0.1:$Port"
    Write-Host 'Sign in with SOC_RUNTIME_API_KEY from .env. No model is downloaded by this command.'
    $runtimeArguments = @($runtimeScript, '--port', "$Port")
    if ($Acceptance) {
        $runtimeArguments += @('--db', (Join-Path $PSScriptRoot 'data\runtime\acceptance.sqlite3'))
        Write-Host 'Using the separate acceptance-test database.'
    }
    & $runtimePython @runtimeArguments
    if ($LASTEXITCODE -ne 0) { throw "SOC runtime stopped with exit code $LASTEXITCODE." }
}
finally {
    Pop-Location
}
