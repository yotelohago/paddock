# Builds the Paddock agent MSI with WiX 5 (dotnet tool install --global wix --version 5.0.2).
#   ./packaging/windows/build.ps1 -Version 0.3.0 -Arch x64 -Exe path\to\paddock.exe -Out dist [-ReadOnly]
# -ReadOnly: the exe was built with -tags readonly; the MSI is named
# paddock-readonly_… and installs as "Paddock Agent (read-only)". Both share
# the upgrade code, so installing one replaces the other.
param(
  [Parameter(Mandatory)] [string] $Version,
  [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
  [Parameter(Mandatory)] [string] $Exe,
  [string] $Out = 'dist',
  [switch] $ReadOnly
)
$ErrorActionPreference = 'Stop'
# MSI versions are numeric (major.minor.build): drop "v" and any -suffix/+build.
$msiVersion = ($Version -replace '^v', '') -replace '[-+].*$', ''
if ($msiVersion -notmatch '^\d+\.\d+\.\d+$') { throw "version $Version is not x.y.z" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$prefix = if ($ReadOnly) { 'paddock-readonly' } else { 'paddock' }
$product = if ($ReadOnly) { 'Paddock Agent (read-only)' } else { 'Paddock Agent' }
$name = "$($prefix)_$($Version -replace '^v', '')_windows_$(if ($Arch -eq 'x64') { 'amd64' } else { 'arm64' }).msi"
wix extension add -g WixToolset.Util.wixext/5.0.2 | Out-Null
wix build -arch $Arch -ext WixToolset.Util.wixext `
  -d "Version=$msiVersion" -d "ExePath=$((Resolve-Path $Exe).Path)" -d "ProductName=$product" `
  -o (Join-Path $Out $name) (Join-Path $PSScriptRoot 'paddock.wxs')
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
Write-Output (Join-Path $Out $name)
