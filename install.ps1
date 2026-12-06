#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$PiExtensionsPath = (Join-Path $env:USERPROFILE '.pi\agent\extensions')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sourceDir = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'extensions'))
if (-not (Test-Path -LiteralPath $sourceDir -PathType Container)) {
    throw "Repository extensions directory not found: $sourceDir"
}

$parentDir = Split-Path -Parent $PiExtensionsPath
if (-not (Test-Path -LiteralPath $parentDir -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $parentDir -Force
}

if (Test-Path -LiteralPath $PiExtensionsPath) {
    $item = Get-Item -LiteralPath $PiExtensionsPath -Force
    $isReparse = ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    if ($isReparse) {
        $existingTarget = $item.Target | Select-Object -First 1
        if ($existingTarget -and [IO.Path]::GetFullPath($existingTarget) -ieq $sourceDir) {
            Write-Output "Already linked: $PiExtensionsPath -> $sourceDir"
            return
        }
        [IO.Directory]::Delete($PiExtensionsPath, $false)
    } else {
        $entries = @(Get-ChildItem -LiteralPath $PiExtensionsPath -Force)
        if ($entries.Count -gt 0) {
            throw "Refusing to replace non-empty directory '$PiExtensionsPath'. Move or archive its files first."
        }
        [IO.Directory]::Delete($PiExtensionsPath, $false)
    }
}

$null = New-Item -ItemType Junction -Path $PiExtensionsPath -Target $sourceDir
Write-Output "Linked $PiExtensionsPath -> $sourceDir"
