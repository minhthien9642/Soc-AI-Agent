<#
.SYNOPSIS
Stop only the model process identified by a receipt from start_local_model.ps1.
.DESCRIPTION
Checks executable and process start time to avoid stopping a reused PID. Never
deletes model files, kills unrelated processes, or changes machine settings.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [Parameter(Mandatory = $true)]
    [string]$PidFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..')).TrimEnd('\', '/')
. (Join-Path $PSScriptRoot 'model_storage.ps1')
$receiptPath = [IO.Path]::GetFullPath($PidFile)
Assert-NoModelPathLink $receiptPath
if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
    throw 'Model PID receipt not found. Use pid_file returned by start_local_model.ps1.'
}
$receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
$recordedPort = 8081
$portProperty = $receipt.PSObject.Properties['port']
if ($null -ne $portProperty) {
    $portText = [string]$portProperty.Value
    if ($portText -notmatch '^\d{4,5}$' -or -not [int]::TryParse($portText, [ref]$recordedPort) -or
        $recordedPort -lt 1024 -or $recordedPort -gt 65535) {
        throw 'The PID receipt does not contain a valid local trial port.'
    }
}
if ($receipt.candidate -notin @('qwen', 'tini', 'gemma') -or $receipt.alias -ne ('soc-' + $receipt.candidate) -or
    $receipt.endpoint -ne "http://127.0.0.1:$recordedPort/v1" -or
    [IO.Path]::GetFileName([string]$receipt.executable) -ne 'llama-server.exe') {
    throw 'The file is not a supported local model PID receipt.'
}
$storage = Resolve-ModelStorageRoot ([string]$receipt.storage_root) $projectRoot
[void](Assert-ContainedModelPath $receiptPath $storage)
$runtimeStorage = $storage
$runtimeRootProperty = $receipt.PSObject.Properties['runtime_storage_root']
if ($null -ne $runtimeRootProperty) {
    if ([string]::IsNullOrWhiteSpace([string]$runtimeRootProperty.Value)) {
        throw 'The PID receipt has an empty runtime storage root.'
    }
    $runtimeStorage = Resolve-ModelStorageRoot ([string]$runtimeRootProperty.Value) $projectRoot
}
$runtimeDirectory = Assert-ContainedModelPath ([string]$receipt.runtime_directory) $runtimeStorage
$expectedExe = Assert-ContainedModelPath ([string]$receipt.executable) $runtimeStorage
$runtimeExe = [IO.Path]::GetFullPath((Join-Path $runtimeDirectory 'llama-server.exe'))
if (-not $expectedExe.Equals($runtimeExe, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Executable must match llama-server.exe in the recorded runtime directory.'
}
$modelProcess = Get-Process -Id ([int]$receipt.server_pid) -ErrorAction SilentlyContinue
if ($null -eq $modelProcess) {
    Write-Host 'This model process is already stopped. Model files are preserved.'
    return
}
$started = [DateTimeOffset]::Parse([string]$receipt.started_at).UtcDateTime
$actualStarted = $modelProcess.StartTime.ToUniversalTime()
if ($modelProcess.Path -ne $expectedExe -or [Math]::Abs(($actualStarted - $started).TotalMilliseconds) -gt 10) {
    throw 'PID identity does not match the receipt. No process was stopped.'
}
if ($PSCmdlet.ShouldProcess("PID $($modelProcess.Id): $expectedExe", 'Stop this verified model process')) {
    Stop-Process -InputObject $modelProcess
    Write-Host 'Local model stopped. Downloaded weights and runtime files are preserved.'
}
