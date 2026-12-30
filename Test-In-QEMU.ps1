# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Starts ZeroSector Scanner in QEMU, with a virtual 4 GB stick. Your real disks are not used.
#   .\Test-In-QEMU.ps1          keeps settings, reports and quarantine from last time
#   .\Test-In-QEMU.ps1 -Fresh   starts with a new stick
#   -Uefi                       starts like a newer PC, without Secure Boot
# The stick is made new by itself when there is a newer image.
param([switch]$Fresh,[switch]$Uefi,[string[]]$QemuOptions=@())
$ErrorActionPreference='Stop'
$qemu="$env:ProgramFiles\qemu"
function Get-Folder([string]$file,[string]$standard){
    if(Test-Path "$PSScriptRoot\$file"){return (Get-Content "$PSScriptRoot\$file" -TotalCount 1).Trim()}
    return $standard
}
$source=Join-Path (Get-Folder 'output-folder.txt' $PSScriptRoot) 'zerosector-scanner.img'
if(-not (Test-Path -LiteralPath $source)){throw "The image cannot be reached: $source"}
# QEMU cannot open images on a network share, so it works on a copy on a local drive.
$work=Join-Path (Get-Folder 'build-location.txt' "$env:LOCALAPPDATA\ZeroSectorBuild") 'qemu-test'
[IO.Directory]::CreateDirectory($work) | Out-Null
$stick="$work\stick.img"; $stamp="$work\made-from.txt"
$version=(Get-Item -LiteralPath $source).LastWriteTimeUtc.ToString('o')
if($Fresh -or -not (Test-Path $stick) -or -not (Test-Path $stamp) -or (Get-Content $stamp) -ne $version){
    Write-Host 'Making a new virtual stick...'
    Copy-Item -LiteralPath $source -Destination $stick -Force
    fsutil sparse setflag $stick | Out-Null
    & "$qemu\qemu-img.exe" resize -q -f raw $stick 4G
    if($LASTEXITCODE -ne 0){throw 'The virtual stick could not be made.'}
    Set-Content $stamp $version
}
$options=@('-accel','whpx','-accel','tcg','-machine','q35','-m','4096','-smp','4','-vga','std',
    '-device','qemu-xhci','-device','usb-tablet','-nic','user,model=e1000e',
    '-drive',"if=none,id=usb,format=raw,file=$stick",'-device','usb-storage,drive=usb,bootindex=0')
$disk=Join-Path (Split-Path $PSScriptRoot) 'zerosector-windows-test-50MiB.img'
if(Test-Path -LiteralPath $disk){$options+='-drive',"file=$disk,format=raw,snapshot=on"}
if($Uefi){$options+='-drive',"if=pflash,format=raw,readonly=on,file=$qemu\share\edk2-x86_64-code.fd"}
& "$qemu\qemu-system-x86_64.exe" @options @QemuOptions
