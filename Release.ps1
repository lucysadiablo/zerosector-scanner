# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Signs the update from the last build, ready for a release on GitHub.
#   .\Release.ps1 -Notes "What is new"
# The secret signing key stays in the folder "signing-key" of the build location. Keep a backup of it.
param([Parameter(Mandatory)][string]$Notes)
$ErrorActionPreference='Stop'
$env:WSL_UTF8='1'
$distro='ZeroSectorBuild'
$place="$env:LOCALAPPDATA\$distro"
if(Test-Path "$PSScriptRoot\build-location.txt"){$place=(Get-Content "$PSScriptRoot\build-location.txt" -TotalCount 1).Trim()}
$output=$PSScriptRoot
if(Test-Path "$PSScriptRoot\output-folder.txt"){$output=(Get-Content "$PSScriptRoot\output-folder.txt" -TotalCount 1).Trim()}
$version=(Get-Content "$PSScriptRoot\VERSION" -TotalCount 1).Trim()
function ConvertTo-LinuxPath([string]$path){'/mnt/'+$path.Substring(0,1).ToLower()+$path.Substring(2).Replace('\','/')}

$file=New-TemporaryFile
try{
    [IO.File]::WriteAllText($file.FullName,$Notes)
    wsl.exe -d $distro -u root --cd $PSScriptRoot -e bash release.sh (ConvertTo-LinuxPath "$place\signing-key") /root/work/zerosector-scanner-update.zip /root/work/release (ConvertTo-LinuxPath $file.FullName)
    if($LASTEXITCODE -ne 0){throw 'The release could not be signed.'}
}finally{Remove-Item -LiteralPath $file.FullName}
$info=Get-Content -LiteralPath "\\wsl.localhost\$distro\root\work\release\release.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if($info.version -ne $version){throw "The last build is version $($info.version), but VERSION says $version. Run Build.ps1 first."}
$target=Join-Path $output "release-$version"
New-Item -ItemType Directory -Force -Path $target | Out-Null
foreach($f in 'zerosector-scanner-update.zip','release.json','release.json.sig'){Copy-Item -LiteralPath "\\wsl.localhost\$distro\root\work\release\$f" -Destination $target -Force}
if((Get-FileHash -LiteralPath (Join-Path $target $info.file)).Hash -ne $info.sha256){throw 'The copied update is damaged.'}
Write-Host "Ready: $target"
Write-Host "On GitHub, create a release with the tag v$version and add these three files to it."
