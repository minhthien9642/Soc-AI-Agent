<#
.SYNOPSIS
Start one already downloaded, verified trial model on an explicit loopback port.
.DESCRIPTION
Uses portable llama.cpp from setup_local_models.ps1. Never downloads, changes
global settings, replaces a running server, or stops a process. The PID receipt
and unique stdout/stderr logs are written under data/model-evaluation/server,
relative to -StorageRoot when supplied (the model lab folder by default).
-RuntimeStorageRoot can reuse an existing pinned runtime read-only; all new logs
and the PID receipt still belong to -StorageRoot. No installation receipt changes.
-ReasoningMode requests llama.cpp auto/on/off behavior. Auto leaves the server
default unchanged; actual thinking support still depends on the model/template.
-ContextTokens explicitly overrides the reviewed installation's 8192-token
default for this process only (2048..32768); the PID receipt records the value.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('qwen', 'tini', 'gemma')]
    [string]$Candidate,
    [string]$StorageRoot,
    [string]$RuntimeStorageRoot,
    [ValidateRange(1024, 65535)]
    [int]$Port = 8081,
    [string]$ManifestPath,
    [ValidateRange(2048, 32768)]
    [int]$ContextTokens = 8192,
    [ValidateSet('auto', 'on', 'off')]
    [string]$ReasoningMode = 'auto',
    # Concurrent request slots; each gets ContextTokens (llama.cpp splits --ctx-size across slots).
    [ValidateRange(1, 2)]
    [int]$Parallel = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ReasoningMode = $ReasoningMode.ToLowerInvariant()
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..')).TrimEnd('\', '/')

. (Join-Path $PSScriptRoot 'model_storage.ps1')
$storageRootPath = Resolve-ModelStorageRoot $StorageRoot $projectRoot
$runtimeStorageRootPath = $storageRootPath
if (-not [string]::IsNullOrWhiteSpace($RuntimeStorageRoot)) {
    $runtimeStorageRootPath = Resolve-ModelStorageRoot $RuntimeStorageRoot $projectRoot
}

function Assert-Hash([string]$Path, [string]$ExpectedHash, $ExpectedSize = $null,
    [string]$AuthorizedRoot = $storageRootPath) {
    $checkedPath = Assert-ContainedModelPath $Path $AuthorizedRoot
    if (-not (Test-Path -LiteralPath $checkedPath -PathType Leaf)) { throw "Missing file: $checkedPath" }
    if ($ExpectedHash -notmatch '^[0-9a-fA-F]{64}$') { throw "Missing pinned SHA256: $checkedPath" }
    if ($null -ne $ExpectedSize -and (Get-Item -LiteralPath $checkedPath).Length -ne [long]$ExpectedSize) {
        throw "File size mismatch; file preserved: $checkedPath"
    }
    if ((Get-FileHash -LiteralPath $checkedPath -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw "SHA256 mismatch; file preserved: $checkedPath"
    }
}

function Resolve-RuntimeStoragePath([string]$RelativePath) {
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [IO.Path]::IsPathRooted($RelativePath) -or
        $RelativePath.Contains(':') -or $RelativePath.Replace('/', '\').Split('\') -contains '..') {
        throw 'Runtime manifest storage paths must remain relative folders without traversal.'
    }
    return Assert-ContainedModelPath (Join-Path $runtimeStorageRootPath $RelativePath) $runtimeStorageRootPath
}

function Quote-NativeArgument([string]$Value) {
    # CommandLineToArgvW quoting; Start-Process joins ArgumentList with spaces.
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

$runtimeManifestPath = Assert-SourcePath (Join-Path $projectRoot 'config/models/runtime.json')
$runtime = Get-Content -LiteralPath $runtimeManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $projectRoot 'config/models/candidates.json'
}
$candidateManifestPath = Assert-SourcePath $ManifestPath
$manifest = Get-Content -LiteralPath $candidateManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$selected = @($manifest.candidates | Where-Object { $_.id -eq $Candidate })
if ($selected.Count -ne 1) { throw "Candidate manifest must contain one '$Candidate' entry." }
$model = $selected[0]
if ([string]$model.artifact.filename -notmatch '^[A-Za-z0-9_.-]+\.gguf$') { throw 'Unsafe model filename.' }
$runtimeDirectory = Resolve-RuntimeStoragePath $runtime.install_directory
$serverExe = Assert-ContainedModelPath (Join-Path $runtimeDirectory 'llama-server.exe') $runtimeStorageRootPath
$modelPath = Assert-StoragePath (Join-Path (Resolve-ModelStoragePath $runtime.model_directory) $model.artifact.filename)
$serverDirectory = Resolve-ModelStoragePath $runtime.server_directory
$alias = 'soc-' + $Candidate
$endpoint = "http://127.0.0.1:$Port/v1"
$healthUrl = "http://127.0.0.1:$Port/health"
if ($model.model -ne $alias -or $model.base_url -ne $endpoint) {
    throw 'Candidate alias and endpoint must match the isolated local trial.'
}
$launch = $runtime.launch
if ($launch.host -ne '127.0.0.1' -or $launch.port -ne 8081 -or $launch.parallel -ne 1 -or
    $launch.context_tokens -ne 8192 -or $launch.gpu_layers -ne 99 -or $launch.threads -ne 8 -or
    $launch.batch_size -ne 256 -or $launch.ubatch_size -ne 128 -or $launch.cache_ram_mib -ne 0) {
    throw 'Runtime must keep the reviewed loopback, single-slot 8192-context and bounded CPU/GPU trial settings.'
}
$arguments = @(
    '--model', $modelPath, '--alias', $alias,
    '--host', '127.0.0.1', '--port', [string]$Port,
    # Two slots raise triage throughput about 30% on one GPU; the reviewed default stays one.
    '--ctx-size', [string]($ContextTokens * $Parallel),
    '--parallel', [string]$Parallel, '--n-gpu-layers', [string]$launch.gpu_layers,
    '--batch-size', [string]$launch.batch_size, '--ubatch-size', [string]$launch.ubatch_size,
    '--threads', [string]$launch.threads, '--cache-ram', [string]$launch.cache_ram_mib,
    '--fit', 'off', '--no-context-shift'
)
if ($ReasoningMode -ne 'auto') {
    $arguments += @('--reasoning', $ReasoningMode)
}
$argumentLine = ($arguments | ForEach-Object { Quote-NativeArgument $_ }) -join ' '
Write-Host "Executable: $serverExe"
Write-Host "Storage root: $storageRootPath"
Write-Host "Read-only runtime root: $runtimeStorageRootPath"
Write-Host "Arguments: $argumentLine"
Write-Host "Endpoint: $endpoint; model alias: $alias"
if (-not $PSCmdlet.ShouldProcess($serverExe, "Verify files and start $alias as a hidden background process")) { return }

if (-not (Test-Path -LiteralPath $serverExe -PathType Leaf)) {
    throw 'Portable runtime is missing. Run setup_local_models.ps1 after approving its downloads.'
}
$receiptPath = Assert-ContainedModelPath (Join-Path $runtimeDirectory 'installation.json') $runtimeStorageRootPath
$receipt = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
$manifestHash = (Get-FileHash -LiteralPath $runtimeManifestPath -Algorithm SHA256).Hash
if ($receipt.runtime_manifest_sha256 -ne $manifestHash -or $receipt.revision -ne $runtime.revision) {
    throw 'Runtime installation receipt does not match the pinned manifest. Run setup to reverify.'
}
$verifiedNames = @()
foreach ($file in $receipt.files) {
    $filePath = Assert-ContainedModelPath (Join-Path $runtimeDirectory $file.path) $runtimeStorageRootPath
    if (-not $filePath.StartsWith($runtimeDirectory + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Runtime receipt contains an out-of-directory path.'
    }
    Assert-Hash $filePath $file.sha256 $file.size_bytes $runtimeStorageRootPath
    $verifiedNames += [IO.Path]::GetFileName($filePath)
}
foreach ($required in @('llama-server.exe', 'ggml-cuda.dll', 'cudart64_12.dll', 'cublas64_12.dll', 'cublasLt64_12.dll')) {
    if ($verifiedNames -notcontains $required) { throw "Verified runtime lacks $required; rerun setup." }
}
$sizeProperty = $model.artifact.PSObject.Properties['size_bytes']
$modelSize = $null
if ($null -ne $sizeProperty) { $modelSize = $sizeProperty.Value }
Assert-Hash $modelPath $model.artifact.sha256 $modelSize

# Try an exclusive local bind. An occupied port is an error, never a reason to kill.
$probeListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
try {
    $probeListener.Server.ExclusiveAddressUse = $true
    $probeListener.Start()
} catch {
    throw "Loopback port $Port is already in use. Stop only your identified trial server before switching models."
} finally { $probeListener.Stop() }

[void][IO.Directory]::CreateDirectory((Assert-StoragePath $serverDirectory))
$runTag = $Candidate + '-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$stdoutPath = Assert-StoragePath (Join-Path $serverDirectory ($runTag + '.stdout.log'))
$stderrPath = Assert-StoragePath (Join-Path $serverDirectory ($runTag + '.stderr.log'))
$pidPath = Assert-StoragePath (Join-Path $serverDirectory ($runTag + '.json'))
$serverProcess = Start-Process -FilePath $serverExe -ArgumentList $argumentLine `
    -WorkingDirectory $runtimeDirectory -WindowStyle Hidden `
    -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
Start-Sleep -Milliseconds 500
$serverProcess.Refresh()
if ($serverProcess.HasExited) {
    throw "llama-server exited ($($serverProcess.ExitCode)). Inspect $stderrPath"
}
$actualLaunch = $launch | ConvertTo-Json | ConvertFrom-Json
$actualLaunch.port = $Port
$actualLaunch.context_tokens = $ContextTokens
$pidReceipt = [ordered]@{
    storage_root = $storageRootPath
    runtime_storage_root = $runtimeStorageRootPath
    source_root = $projectRoot
    runtime_directory = $runtimeDirectory
    server_directory = $serverDirectory
    candidate = $Candidate
    port = $Port
    reasoning_mode = $ReasoningMode
    alias = $alias
    server_pid = $serverProcess.Id
    started_at = $serverProcess.StartTime.ToUniversalTime().ToString('o')
    executable = $serverExe
    model_path = $modelPath
    model_sha256 = $model.artifact.sha256
    runtime_revision = $runtime.revision
    runtime_manifest_sha256 = $manifestHash.ToLowerInvariant()
    candidate_manifest = $candidateManifestPath
    launch = $actualLaunch
    endpoint = $endpoint
    health_url = $healthUrl
    arguments = $arguments
    stdout = $stdoutPath
    stderr = $stderrPath
}
$pidReceipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pidPath -Encoding UTF8
Write-Host "Started PID $($serverProcess.Id). Model loading may still be in progress."
Write-Host "PID receipt: $pidPath"
Write-Host "stdout: $stdoutPath"
Write-Host "stderr: $stderrPath"
Write-Host "Check $healthUrl for readiness. This command did not send a chat request."
[pscustomobject]@{ server_pid = $serverProcess.Id; candidate = $Candidate; pid_file = $pidPath; stdout = $stdoutPath; stderr = $stderrPath }
