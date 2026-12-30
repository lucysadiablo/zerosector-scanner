# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Builds zerosector-scanner.img in a separate Debian WSL environment named ZeroSectorBuild.
# -Test also boots the image in virtual machines and checks the scan results.
# The finished image goes to -Output, to the folder named in output-folder.txt, or next to this script.
param([switch]$Test,[string]$Output)
$ErrorActionPreference='Stop'
$env:WSL_UTF8='1'
$distro='ZeroSectorBuild'
if(-not $Output -and (Test-Path "$PSScriptRoot\output-folder.txt")){$Output=(Get-Content "$PSScriptRoot\output-folder.txt" -TotalCount 1).Trim()}
if(-not $Output){$Output=$PSScriptRoot}
if(-not (Test-Path -LiteralPath $Output)){throw "The output folder cannot be reached: $Output"}
if((wsl.exe -l -q) -notcontains $distro){
    # About 12 GB on a drive inside this PC. build-location.txt can name another folder.
    $location="$env:LOCALAPPDATA\$distro"
    if(Test-Path "$PSScriptRoot\build-location.txt"){$location=(Get-Content "$PSScriptRoot\build-location.txt" -TotalCount 1).Trim()}
    wsl.exe --install Debian --name $distro --location $location --no-launch
    if($LASTEXITCODE -ne 0){throw 'The Debian build environment could not be created.'}
}
function Invoke-Build([string]$command){
    wsl.exe -d $distro -u root --cd $PSScriptRoot -e bash -c $command
    if($LASTEXITCODE -ne 0){throw "Failed: $command"}
}
Invoke-Build 'bash tools.sh && bash build.sh /root/work/zerosector-scanner.img'
if($Test){
    Invoke-Build 'bash tests/all.sh /root/work/zerosector-scanner.img /root/work/test'
}
foreach($f in 'zerosector-scanner.img','zerosector-scanner.img.sha256','zerosector-scanner-update.zip'){
    Copy-Item -LiteralPath "\\wsl.localhost\$distro\root\work\$f" -Destination $Output -Force
}
$want=(Get-Content -LiteralPath (Join-Path $Output 'zerosector-scanner.img.sha256')).Split(' ')[0]
if((Get-FileHash -LiteralPath (Join-Path $Output 'zerosector-scanner.img')).Hash -ne $want){throw 'The copied image is damaged.'}
Write-Host "Ready: $(Join-Path $Output 'zerosector-scanner.img')"
