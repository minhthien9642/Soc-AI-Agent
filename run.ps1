<#
.SYNOPSIS
Start the local SOC stack; Ctrl+C stops only services started by this invocation.
.DESCRIPTION
Keep this PowerShell window open. Ctrl+C also stops the local AI model started by
this launcher and its child processes. Model files and SQLite data are preserved.
Services already running before this command are reused and left running.
#>
[CmdletBinding()]
param(
    [ValidateSet('gemma', 'qwen', 'tini')]
    [string]$Candidate = 'gemma',
    [string]$ModelRoot,
    [string]$RuntimeRoot,
    [string]$ManifestPath,
    [ValidateRange(2048, 32768)]
    [int]$ContextTokens = 16384,
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
$runtimePython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $runtimePython -PathType Leaf)) {
    throw 'Missing .venv. Install the project dependencies with uv sync --frozen first.'
}
$launcherArguments = @('-B', (Join-Path $PSScriptRoot 'scripts\run_stack.py'),
    '--candidate', $Candidate, '--context-tokens', [string]$ContextTokens)
if ($ModelRoot) { $launcherArguments += @('--model-root', $ModelRoot) }
if ($RuntimeRoot) { $launcherArguments += @('--runtime-root', $RuntimeRoot) }
if ($ManifestPath) { $launcherArguments += @('--manifest', $ManifestPath) }
if ($Check) { $launcherArguments += '--check' }
if (-not $Check) {
    Write-Host 'Keep this window open. Ctrl+C stops the local AI and services started here; existing services are preserved.'
}
& $runtimePython @launcherArguments
if ($LASTEXITCODE -ne 0) { throw "SOC launcher exited with code $LASTEXITCODE. See the message and log folder above." }
