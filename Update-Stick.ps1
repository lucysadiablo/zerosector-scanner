# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 lucysadiablo
# Updates a ZeroSector Scanner stick without erasing it. Quarantine, desktop files, reports
# and settings stay. Uses zerosector-scanner-update.zip from the build.
#   .\Update-Stick.ps1                  finds the stick and asks before writing
#   -Package FILE                       another update file
#   -Folder PATH -Yes                   for tests: a folder instead of a stick, no question
param([string]$Package,[string]$Folder,[switch]$Yes)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$name='zerosector-scanner-update.zip'
if(-not $Package){
    $places=@($PSScriptRoot)
    if(Test-Path "$PSScriptRoot\output-folder.txt"){$places=@((Get-Content "$PSScriptRoot\output-folder.txt" -TotalCount 1).Trim())+$places}
    $Package=$places | ForEach-Object {Join-Path $_ $name} | Where-Object {Test-Path -LiteralPath $_} | Select-Object -First 1
    if(-not $Package){throw "$name was not found. Run Build.ps1 first, or use -Package."}
}

# --- Find the stick ---
if($Folder){$root=$Folder.TrimEnd('\')}
else{
    $sticks=@(Get-Volume | Where-Object {$_.FileSystemLabel -eq 'ZS-SCANNER' -and $_.DriveType -eq 'Removable' -and $_.DriveLetter})
    if($sticks.Count -eq 0){throw 'No ZeroSector Scanner stick was found. Plug it in and try again.'}
    if($sticks.Count -gt 1){throw 'More than one ZeroSector Scanner stick was found. Leave only one plugged in.'}
    $root="$($sticks[0].DriveLetter):"
}
if(-not (Test-Path -LiteralPath "$root\syslinux\ldlinux.c32") -or -not (Test-Path -LiteralPath "$root\signatures")){throw "$root is not a ZeroSector Scanner stick."}

function Get-Sha([IO.Stream]$stream){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLower()}finally{$sha.Dispose()}
}
function Get-FileSha([string]$path){$s=[IO.File]::OpenRead($path);try{return Get-Sha $s}finally{$s.Dispose()}}
function Get-DatabaseVersion([string]$path){      # third field of a ClamAV database file
    if(-not (Test-Path -LiteralPath $path)){return 0}
    $s=[IO.File]::OpenRead($path);try{$b=New-Object byte[] 512;[void]$s.Read($b,0,512)}finally{$s.Dispose()}
    $f=[Text.Encoding]::ASCII.GetString($b).Split(':')
    if($f[0] -ne 'ClamAV-VDB' -or $f.Count -lt 4){return 0}
    return [int]$f[2]
}

$zip=[IO.Compression.ZipFile]::OpenRead($Package)
try{
    $list=$zip.GetEntry('update.sha256'); if(-not $list){throw 'This is not a ZeroSector Scanner update.'}
    $reader=New-Object IO.StreamReader($list.Open());$text=$reader.ReadToEnd();$reader.Dispose()
    $want=[ordered]@{}
    foreach($line in $text.Split("`n")){
        if($line -match '^([0-9a-f]{64})  ([A-Za-z0-9][\w ./+@~-]*)$' -and $Matches[2] -notmatch '\.\.'){$want[$Matches[2]]=$Matches[1]}
        elseif($line.Trim()){throw "Unexpected line in the update: $line"}
    }
    $reader=New-Object IO.StreamReader($zip.GetEntry('version.txt').Open());$new=$reader.ReadToEnd().Trim();$reader.Dispose()
    $old=if(Test-Path -LiteralPath "$root\version.txt"){(Get-Content -LiteralPath "$root\version.txt" -TotalCount 1).Trim()}else{'an older version'}
    # The start code sits outside the files, so only Rufus can replace it.
    if((Get-FileSha "$root\syslinux\ldlinux.c32") -ne $want['start-code/ldlinux.c32']){
        throw 'This update has new start code. Write the full image with Rufus this time. Save your files from the stick first, because that erases it.'
    }

    Write-Host "Stick:   $root"
    Write-Host "Now:     $old"
    Write-Host "Update:  $new"
    Write-Host 'Kept:    quarantine, desktop files, reports, settings and remembered results'
    if(-not $Yes -and (Read-Host 'Update this stick? Type yes') -ne 'yes'){Write-Host 'Nothing was changed.';return}

    # --- Copy everything next to the old files and check it ---
    $work="$root\update.new"
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    # The previous version, kept by the scanner's own update, would take the space.
    if((Test-Path -LiteralPath "$root\live\vmlinuz") -and (Test-Path -LiteralPath "$root\live.old")){Remove-Item -LiteralPath "$root\live.old" -Recurse -Force}
    $files=@($want.Keys | Where-Object {$_ -notlike 'start-code/*'})
    $total=($files | ForEach-Object {$zip.GetEntry($_).Length} | Measure-Object -Sum).Sum
    $free=(New-Object IO.DriveInfo($(if($Folder){'C:'}else{$root}))).AvailableFreeSpace
    if(-not $Folder -and $free -lt $total+50MB){throw "The stick needs $([math]::Ceiling(($total+50MB)/1MB)) MB of free space for the update."}
    $done=0;$buffer=New-Object byte[] 4MB
    foreach($f in $files){
        if($f -like 'signatures/*' -and (Get-DatabaseVersion "$root\$($f.Replace('/','\'))") -gt 0){
            $s=$zip.GetEntry($f).Open();$b=New-Object byte[] 512;$n=0
            while($n -lt 512 -and ($r=$s.Read($b,$n,512-$n)) -gt 0){$n+=$r};$s.Dispose()
            if([int]([Text.Encoding]::ASCII.GetString($b).Split(':')[2]) -le (Get-DatabaseVersion "$root\$($f.Replace('/','\'))")){$done+=$zip.GetEntry($f).Length;continue}
        }
        $target="$work\$($f.Replace('/','\'))"
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
        $in=$zip.GetEntry($f).Open();$out=New-Object IO.FileStream($target,'Create','Write','None',1MB,'WriteThrough')
        try{while(($r=$in.Read($buffer,0,$buffer.Length)) -gt 0){$out.Write($buffer,0,$r);$done+=$r
            Write-Progress -Activity 'Copying to the stick' -Status $f -PercentComplete ([math]::Min(100,100*$done/$total))}
            $out.Flush($true)}finally{$out.Dispose();$in.Dispose()}
        if((Get-FileSha $target) -ne $want[$f]){throw "The copy of $f is damaged. The stick was not changed."}
    }
    Write-Progress -Activity 'Copying to the stick' -Completed

    # --- Switch. The big parts are only renamed, which takes a moment ---
    foreach($d in 'live','licenses'){
        if(Test-Path -LiteralPath "$root\$d.old"){Remove-Item -LiteralPath "$root\$d.old" -Recurse -Force}
        if(Test-Path -LiteralPath "$root\$d"){Rename-Item -LiteralPath "$root\$d" "$d.old"}
        Move-Item -LiteralPath "$work\$d" "$root\$d"
    }
    foreach($t in Get-ChildItem -LiteralPath $work -Recurse -File){
        $to=$root+$t.FullName.Substring($work.Length)
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($to))
        Move-Item -LiteralPath $t.FullName $to -Force
    }
    foreach($f in $files){ if($f -notlike 'signatures/*' -and (Get-FileSha "$root\$($f.Replace('/','\'))") -ne $want[$f]){throw "$f is damaged on the stick. Run this script again."} }
    foreach($d in 'live.old','licenses.old','update.new'){ if(Test-Path -LiteralPath "$root\$d"){Remove-Item -LiteralPath "$root\$d" -Recurse -Force} }
    Write-Host "The stick now has version $new. Eject it in Windows before you unplug it."
}finally{$zip.Dispose()}
