#requires -Version 5.1
<#
.SYNOPSIS
Exports offline Dawn player progress from one game installation.
.DESCRIPTION
Drop the folder containing destiny2.exe onto Export-Dawn-Save.cmd.
The archive preserves both supported layouts, matching WALs and saved loadout presets.
#>
[CmdletBinding()]
param(
    [string] $SourceGame,
    [string] $OutputDirectory,
    [switch] $ShowInExplorer
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-GameClosed {
    if (Get-Process -Name destiny2 -ErrorAction SilentlyContinue) {
        throw 'Close Destiny 2 before exporting the Dawn save, then try again.'
    }
}

if ([string]::IsNullOrWhiteSpace($SourceGame)) { $SourceGame = $env:DAWN_SAVE_EXPORT_SOURCE }
if ([string]::IsNullOrWhiteSpace($SourceGame)) { $SourceGame = Read-Host 'Path to the Dawn game folder' }
if ([string]::IsNullOrWhiteSpace($SourceGame)) { throw 'Drop or enter the folder containing destiny2.exe.' }
$SourceGame = $SourceGame.Trim().Trim('"')
$source = Get-Item -LiteralPath $SourceGame -Force
if ($source -isnot [IO.DirectoryInfo] -or
    -not [IO.File]::Exists((Join-Path $source.FullName 'destiny2.exe'))) {
    throw 'Use the Dawn game folder that contains destiny2.exe.'
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = $PSScriptRoot }
$output = Get-Item -LiteralPath $OutputDirectory -Force
if ($output -isnot [IO.DirectoryInfo]) { throw 'The output directory must be a folder.' }
Assert-GameClosed

Add-Type -AssemblyName System.IO.Compression
$files = New-Object 'System.Collections.Generic.List[object]'
$profiles = New-Object 'System.Collections.Generic.List[object]'
$partialCreated = $false
$name = 'Dawn-Save-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [Guid]::NewGuid().ToString('N').Substring(0, 8)
$zipPath = Join-Path $output.FullName ($name + '.zip')
$partialPath = Join-Path $output.FullName ($name + '.partial')

try {
    foreach ($layout in @('bin/x64/Dawn', 'Dawn')) {
        $database = Join-Path $source.FullName ($layout + '/player-state.db')
        $wal = $database + '-wal'
        $hasWal = [IO.File]::Exists($wal)
        if (-not [IO.File]::Exists($database)) {
            if ($hasWal) { throw "The WAL in $layout has no matching player-state.db." }
            continue
        }
        if ([IO.File]::Exists($database + '-journal')) {
            throw "Dawn has a recovery journal in $layout. Open that install once and exit normally before exporting."
        }

        $profiles.Add([pscustomobject]@{ Database = $database; Wal = $wal; HasWal = $hasWal })
        $relative = $layout + '/player-state.db'
        $layoutFiles = [ordered]@{ $relative = $database }
        if ($hasWal) { $layoutFiles.Add(($relative + '-wal'), $wal) }
        $presets = $layout + '/loadouts.json'
        $presetsPath = Join-Path $source.FullName $presets
        if ([IO.File]::Exists($presetsPath)) { $layoutFiles.Add($presets, $presetsPath) }
        foreach ($entry in $layoutFiles.GetEnumerator()) {
            try {
                $stream = [IO.File]::Open($entry.Value, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            } catch {
                throw "Could not open $($entry.Key) for an offline copy. Close Dawn and any save editors. $($_.Exception.Message)"
            }
            $files.Add([pscustomobject]@{ EntryName = $entry.Key; Stream = $stream })
            if ($entry.Value -eq $database -and $stream.Length -eq 0) {
                throw "The database in $layout is empty. Check the Dawn install you last played."
            }
        }
    }
    if ($profiles.Count -eq 0) {
        throw 'No player-state.db was found in bin\x64\Dawn or Dawn. Use the install or test session that has the save.'
    }
    Assert-GameClosed

    $zipFile = [IO.File]::Open($partialPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $partialCreated = $true
    try {
        $archive = [IO.Compression.ZipArchive]::new($zipFile, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            $records = foreach ($file in $files) {
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($file.Stream)).Replace('-', '') }
                finally { $sha.Dispose() }
                $file.Stream.Position = 0
                $entry = $archive.CreateEntry($file.EntryName, [IO.Compression.CompressionLevel]::Optimal)
                $destination = $entry.Open()
                try { $file.Stream.CopyTo($destination) }
                finally { $destination.Dispose() }
                [ordered]@{ path = $file.EntryName; size = $file.Stream.Length; sha256 = $hash }
            }
            $manifest = [ordered]@{
                format = 'dawn-save'
                schema = 1
                files = @($records)
            }
            $entry = $archive.CreateEntry('dawn-save.json', [IO.Compression.CompressionLevel]::Optimal)
            $writer = [IO.StreamWriter]::new($entry.Open(), [Text.UTF8Encoding]::new($false))
            try { $writer.WriteLine(($manifest | ConvertTo-Json -Depth 5)) }
            finally { $writer.Dispose() }
        } finally { $archive.Dispose() }
    } finally { $zipFile.Dispose() }

    Assert-GameClosed
    foreach ($profile in $profiles) {
        if ($profile.HasWal -ne [IO.File]::Exists($profile.Wal) -or [IO.File]::Exists($profile.Database + '-journal')) {
            throw 'A save sidecar changed during export. Exit Dawn and any save tools, then export again.'
        }
    }
    [IO.File]::Move($partialPath, $zipPath)
    $partialCreated = $false
} finally {
    foreach ($file in $files) { $file.Stream.Dispose() }
    if ($partialCreated) { [IO.File]::Delete($partialPath) }
}

Write-Output $zipPath
if ($ShowInExplorer) {
    try { Start-Process -FilePath explorer.exe -ArgumentList ('/select,"' + $zipPath + '"') }
    catch { Write-Warning "Open the exporter folder to find $name.zip." }
}
