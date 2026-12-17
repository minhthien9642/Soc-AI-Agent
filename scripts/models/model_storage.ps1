# Shared read-only path validation for the portable model setup and launcher.
# Dot-source after defining $projectRoot; no directory is created by this file.
function Assert-NoModelPathLink([string]$Path) {
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        $item = $null
        try {
            # Get-Item also sees a dangling junction, for which Test-Path may
            # return false. Only a genuinely absent path is allowed here.
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        } catch [Management.Automation.ItemNotFoundException] {
            $item = $null
        }
        if ($null -ne $item) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing a junction or symbolic link in a model path: $cursor"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
}

function Resolve-ModelStorageRoot([string]$RequestedRoot, [string]$SourceRoot) {
    if ([string]::IsNullOrWhiteSpace($RequestedRoot)) {
        $absolute = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
    } else {
        # A drive-qualified local folder is intentional; drive-relative, UNC,
        # device paths and traversal are not accepted as storage destinations.
        if ($RequestedRoot -notmatch '^[A-Za-z]:[\\/]' -or $RequestedRoot.Substring(2).Contains(':') -or
            $RequestedRoot.Replace('/', '\').Split('\') -contains '..') {
            throw 'StorageRoot must be an absolute local-drive folder without traversal.'
        }
        $absolute = [IO.Path]::GetFullPath($RequestedRoot).TrimEnd('\', '/')
        $source = [IO.Path]::GetFullPath($SourceRoot).TrimEnd('\', '/')
        if ($absolute -match '^[A-Za-z]:$' -or
            $source.StartsWith($absolute + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'StorageRoot cannot be a drive root or an ancestor of the model lab.'
        }
    }
    Assert-NoModelPathLink $absolute
    if ((Test-Path -LiteralPath $absolute) -and -not (Test-Path -LiteralPath $absolute -PathType Container)) {
        throw "StorageRoot must be a directory: $absolute"
    }
    return $absolute
}

function Assert-ContainedModelPath([string]$Path, [string]$Root) {
    if ($Path.Replace('/', '\').Split('\') -contains '..') {
        throw "Traversal is not accepted in a model path: $Path"
    }
    $absolute = [IO.Path]::GetFullPath($Path)
    if (-not $absolute.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path must remain inside its authorized root: $absolute"
    }
    Assert-NoModelPathLink $absolute
    return $absolute
}

function Assert-SourcePath([string]$Path) {
    return Assert-ContainedModelPath $Path (Join-Path $projectRoot 'config/models')
}

function Assert-StoragePath([string]$Path) {
    return Assert-ContainedModelPath $Path $storageRootPath
}

function Resolve-ModelStoragePath([string]$RelativePath) {
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [IO.Path]::IsPathRooted($RelativePath) -or
        $RelativePath.Contains(':') -or $RelativePath.Replace('/', '\').Split('\') -contains '..') {
        throw 'Manifest storage paths must be relative folders without traversal.'
    }
    return Assert-StoragePath (Join-Path $storageRootPath $RelativePath)
}
