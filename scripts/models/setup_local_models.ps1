<#
.SYNOPSIS
Download selected pinned local-trial models and portable llama.cpp.
.DESCRIPTION
Review with -WhatIf before approving downloads. No global installation, environment
file, PATH, service, firewall, or CUDA Toolkit changes. Existing valid files are
reused; existing corrupt files are left in place and cause a failure. Partial curl
downloads remain as .part files and can be resumed by running the same command.
An optional -StorageRoot keeps all runtime/model/download files under that absolute
folder. Source manifests are always read from the model lab in this project.
.EXAMPLE
.\scripts\setup_local_models.ps1 -Candidate all -WhatIf
.EXAMPLE
.\scripts\setup_local_models.ps1 -RuntimeOnly
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param(
    [ValidateSet('qwen', 'tini', 'all')]
    [string]$Candidate = 'all',
    [switch]$RuntimeOnly,
    [string]$StorageRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..')).TrimEnd('\', '/')

. (Join-Path $PSScriptRoot 'model_storage.ps1')
$storageRootPath = Resolve-ModelStorageRoot $StorageRoot $projectRoot

function Get-OptionalProperty($Object, [string]$Name) {
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Assert-Artifact($Artifact) {
    if ([string]$Artifact.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw 'Every artifact must have a pinned SHA256.'
    }
    if ([string]$Artifact.filename -notmatch '^[A-Za-z0-9_.-]+$') {
        throw 'Artifact filename must be a single safe filename.'
    }
    $uri = [Uri]$Artifact.download_url
    if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or
        $uri.Host -notin @('github.com', 'huggingface.co')) {
        throw 'Artifact downloads must use HTTPS on GitHub or Hugging Face.'
    }
    $size = Get-OptionalProperty $Artifact 'size_bytes'
    if ($null -ne $size -and [long]$size -le 0) {
        throw 'size_bytes must be positive when provided.'
    }
}

function Assert-Hash([string]$Path, [string]$ExpectedHash, $ExpectedSize = $null) {
    $checkedPath = Assert-StoragePath $Path
    if (-not (Test-Path -LiteralPath $checkedPath -PathType Leaf)) {
        throw "Missing file: $checkedPath"
    }
    if ($null -ne $ExpectedSize -and (Get-Item -LiteralPath $checkedPath).Length -ne [long]$ExpectedSize) {
        throw "File size mismatch; file preserved for review: $checkedPath"
    }
    if ((Get-FileHash -LiteralPath $checkedPath -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw "SHA256 mismatch; file preserved for review: $checkedPath"
    }
}

function Get-VerifiedDownload($Artifact, [string]$Directory) {
    Assert-Artifact $Artifact
    $target = Assert-StoragePath (Join-Path $Directory $Artifact.filename)
    $size = Get-OptionalProperty $Artifact 'size_bytes'
    if (Test-Path -LiteralPath $target) {
        Assert-Hash $target $Artifact.sha256 $size
        Write-Host "Verified existing file: $target"
        return $target
    }
    $partial = Assert-StoragePath ($target + '.part')
    $completePartial = $false
    if (Test-Path -LiteralPath $partial) {
        if (-not (Test-Path -LiteralPath $partial -PathType Leaf)) {
            throw "Partial download is not a regular file: $partial"
        }
        $partialSize = (Get-Item -LiteralPath $partial).Length
        if ($null -ne $size -and $partialSize -gt [long]$size) {
            throw "Partial download is too large; file preserved: $partial"
        }
        $completePartial = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -eq $Artifact.sha256
        if (-not $completePartial -and $null -ne $size -and $partialSize -eq [long]$size) {
            throw "Completed partial has a wrong SHA256; file preserved: $partial"
        }
    }
    if (-not $completePartial) {
        Write-Host "Downloading or resuming: $($Artifact.filename)"
        & curl.exe --location --fail --show-error --retry 3 --retry-delay 2 `
            --connect-timeout 30 --speed-time 120 --speed-limit 1024 `
            --proto '=https' --proto-redir '=https' --continue-at - `
            --output $partial $Artifact.download_url
        if ($LASTEXITCODE -ne 0) {
            throw "curl failed ($LASTEXITCODE). Partial file preserved for retry: $partial"
        }
    }
    Assert-Hash $partial $Artifact.sha256 $size
    # Both paths are checked storage paths. No existing destination is replaced.
    [void](Assert-StoragePath $partial)
    [void](Assert-StoragePath $target)
    Move-Item -LiteralPath $partial -Destination $target
    Write-Host "Downloaded and verified: $target"
    return $target
}

function Expand-VerifiedArchive([string]$ArchivePath, [string]$Directory) {
    $archive = [IO.Compression.ZipFile]::OpenRead((Assert-StoragePath $ArchivePath))
    try {
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            # Reject archive traversal, absolute paths, ADS, and Unix symlinks.
            $entryName = $entry.FullName.Replace('/', '\')
            if ([IO.Path]::IsPathRooted($entryName) -or $entryName.Contains(':') -or
                $entryName.Split('\') -contains '..' -or
                (($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) {
                throw "Unsafe ZIP member: $($entry.FullName)"
            }
            $destination = Assert-StoragePath (Join-Path $Directory $entryName)
            if (-not $destination.StartsWith($Directory.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                throw "ZIP member escapes runtime directory: $($entry.FullName)"
            }
            $stream = $entry.Open()
            $hasher = [Security.Cryptography.SHA256]::Create()
            try {
                $entryHash = ([BitConverter]::ToString($hasher.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
            } finally {
                $hasher.Dispose()
                $stream.Dispose()
            }
            if (Test-Path -LiteralPath $destination) {
                Assert-Hash $destination $entryHash $entry.Length
            } else {
                $parent = Assert-StoragePath ([IO.Path]::GetDirectoryName($destination))
                [void][IO.Directory]::CreateDirectory($parent)
                $temporary = Assert-StoragePath ($destination + '.' + [Guid]::NewGuid().ToString('N') + '.part')
                $inputStream = $entry.Open()
                $outputStream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
                try { $inputStream.CopyTo($outputStream) } finally {
                    $outputStream.Dispose()
                    $inputStream.Dispose()
                }
                Assert-Hash $temporary $entryHash $entry.Length
                [void](Assert-StoragePath $temporary)
                [void](Assert-StoragePath $destination)
                Move-Item -LiteralPath $temporary -Destination $destination
            }
            [pscustomobject]@{
                path = $destination.Substring($Directory.Length + 1).Replace('\', '/')
                size_bytes = [long]$entry.Length
                sha256 = $entryHash
            }
        }
    } finally { $archive.Dispose() }
}

$runtimeManifestPath = Assert-SourcePath (Join-Path $projectRoot 'config/models/runtime.json')
$runtime = Get-Content -LiteralPath $runtimeManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$runtimeDirectory = Resolve-ModelStoragePath $runtime.install_directory
$downloadDirectory = Resolve-ModelStoragePath $runtime.download_directory
$modelDirectory = Resolve-ModelStoragePath $runtime.model_directory
$modelsToDownload = @()
if (-not $RuntimeOnly) {
    $manifestPath = Assert-SourcePath (Join-Path $projectRoot 'config/models/candidates.json')
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $candidateIds = @($manifest.candidates | ForEach-Object { $_.id })
    if ($candidateIds.Count -ne 2 -or @($candidateIds | Select-Object -Unique).Count -ne 2 -or
        $candidateIds -notcontains 'qwen' -or $candidateIds -notcontains 'tini') {
        throw 'Candidate manifest must contain exactly qwen and tini.'
    }
    foreach ($model in $manifest.candidates) {
        if ($Candidate -eq 'all' -or $model.id -eq $Candidate) {
            $artifact = $model.artifact
            if ([string]$artifact.revision -notmatch '^[0-9a-fA-F]{40}$' -or
                [string]$artifact.repository -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
                throw "Model $($model.id) needs a pinned repository and full commit revision."
            }
            $expectedUrl = 'https://huggingface.co/' + $artifact.repository + '/resolve/' + $artifact.revision + '/' + $artifact.filename
            $downloadUrl = Get-OptionalProperty $artifact 'download_url'
            if ($null -eq $downloadUrl) {
                $artifact | Add-Member -NotePropertyName download_url -NotePropertyValue $expectedUrl
            } elseif ($downloadUrl -ne $expectedUrl) {
                throw "Model download URL does not match its pinned artifact: $($model.id)"
            }
            Assert-Artifact $artifact
            $modelsToDownload += $artifact
        }
    }
}
foreach ($artifact in $runtime.artifacts) { Assert-Artifact $artifact }

Write-Host "Portable runtime: $runtimeDirectory"
Write-Host "Storage root: $storageRootPath"
Write-Host "Verified ZIP archives: $downloadDirectory"
foreach ($artifact in $runtime.artifacts) { Write-Host "  $($artifact.filename): $($artifact.download_url)" }
if ($modelsToDownload.Count -gt 0) { Write-Host "Trial models: $modelDirectory" }
foreach ($artifact in $modelsToDownload) { Write-Host "  $($artifact.filename): $($artifact.download_url)" }
if (-not $PSCmdlet.ShouldProcess($storageRootPath, 'Download pinned archives/models, verify SHA256, and extract the portable runtime')) {
    return
}

[void](Get-Command curl.exe -CommandType Application -ErrorAction Stop)
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
foreach ($directory in @($runtimeDirectory, $downloadDirectory)) {
    [void](Assert-StoragePath $directory)
    [void][IO.Directory]::CreateDirectory($directory)
}
if ($modelsToDownload.Count -gt 0) { [void][IO.Directory]::CreateDirectory($modelDirectory) }
$installedFiles = @()
foreach ($artifact in $runtime.artifacts) {
    $archivePath = Get-VerifiedDownload $artifact $downloadDirectory
    $installedFiles += @(Expand-VerifiedArchive $archivePath $runtimeDirectory)
}
$receiptPath = Assert-StoragePath (Join-Path $runtimeDirectory 'installation.json')
$receipt = [ordered]@{
    version = 1
    storage_root = $storageRootPath
    source_root = $projectRoot
    runtime_directory = $runtimeDirectory
    download_directory = $downloadDirectory
    model_directory = $modelDirectory
    server_directory = (Resolve-ModelStoragePath $runtime.server_directory)
    runtime_manifest = $runtimeManifestPath
    stable_release = $runtime.stable_release
    binary_release = $runtime.binary_release
    revision = $runtime.revision
    runtime_manifest_sha256 = (Get-FileHash -LiteralPath $runtimeManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    installed_at = [DateTime]::UtcNow.ToString('o')
    files = @($installedFiles | Sort-Object path -Unique)
}
$receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $receiptPath -Encoding UTF8
foreach ($artifact in $modelsToDownload) { [void](Get-VerifiedDownload $artifact $modelDirectory) }
Write-Host 'Setup complete. No model server was started.'
