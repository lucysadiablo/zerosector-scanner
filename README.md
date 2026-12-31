# ZeroSector Scanner

A bootable USB stick with a small desktop that scans a computer for malware while Windows or Linux is not running. It uses the ClamAV engine on a minimal Debian 13 with Debian's signed kernel, so it starts with Secure Boot on.

> **Use it at your own risk.** ZeroSector Scanner comes with no warranty, and its authors are not liable for any damage or lost data. It includes tools that can erase entire disks. Back up your important files first. See [DISCLAIMER.md](DISCLAIMER.md).

## Make the stick

Use a USB stick of 4 GB or more. **Everything on it will be erased.**

1. Download the file ending in `-image.zip` from the [releases](https://github.com/lucysadiablo/zerosector-scanner/releases) and unzip it, or [build the image yourself](#build).
2. Open the `.img` file in [Rufus](https://rufus.ie) or [balenaEtcher](https://etcher.balena.io).
3. Select the USB stick, check that it is the right one, and start.

At the first start, the free space on the stick becomes the quarantine.

## Scan

1. In Windows, choose **Restart**, not **Shut down**. Fast Startup leaves a shut-down Windows disk half-saved, and files cannot be quarantined from it.
2. Start the computer from the stick. The boot menu key is usually F12, F11, F10, F9 or Esc.
3. Unlock encrypted disks with **Unlock disk...**. For BitLocker you need the 48-digit recovery key or the disk password. A PIN will not work.
4. To scan a network share, choose **Add network share...**. Computers and storage devices with shared folders are found automatically: choose one, enter its user name and password if needed, and pick a folder. For a server on another network, type its address. See [Saved network logins](#saved-network-logins).
5. Tick what to scan and choose **Start scan**.

If the desktop does not appear, choose **Text menus** in the start menu. The text menus only report. They have no quarantine.

### Make scans faster

ClamAV compares every program with more than 270,000 rules, which takes about 0.3 seconds of processor time per program. ZeroSector Scanner therefore checks first which files need it, on all processor threads:

1. **Genuine Microsoft files** are skipped if their checksum is in one of Microsoft's signed catalogs on the scanned Windows, and the signature is valid. A file with hidden data behind its signature is always scanned.
2. **Unchanged files** are skipped if exactly the same contents were found clean before. The checksums (SHA-256) are saved on the stick, also when a scan is stopped, so the next scan continues where the last one ended. Results expire after 7 days, because newer definitions can find more.
3. Only the rest goes to ClamAV. Very large files come last.

Choose the scan type next to **Start scan**: full, quick (the places and file types malware usually uses) or only files changed in the last 30 days. A file's date can be faked, so run a full scan now and then.

In the **Settings** tab you can turn these checks off, choose how large music and video files must be to be skipped, and how many files are scanned at the same time. A file only counts as music or video if its contents are.

### Heat and processor use

**Processor use** in the **Settings** tab limits how hard a scan works: **Quiet** uses a quarter of the processor, **Balanced** (the standard) half, and **Maximum** all of it, with turbo speed. A scan also pauses at 85 °C until the processor has cooled down a little. You can change this temperature. Some computers do not report theirs, and then only the processor use is limited.

### ClamAV settings

The **Settings** tab also has 49 options of the ClamAV engine, with explanations: which kinds of files to look inside, what to report, limits, and expert values. **Back to standard settings** undoes all changes. The report lists every changed option.

Files that are reported only because of an extra option, such as documents with macros, are never moved automatically.

All settings are saved on the stick. The text menus do not use them, and always scan every file.

## What happens to detected files

| Detected file | What ZeroSector Scanner does |
| --- | --- |
| Genuine Windows file, proven by Microsoft's signature or the built-in list | Tells you. Never moved. Almost certainly a false alarm |
| Windows or Linux system file that could not be verified | Warns you. Never moved, because the computer may not start without it |
| Mailbox, virtual disk, very large file, or only suspicious | Left in place. You decide |
| File on a network share | Reported. Shares are only read |
| Program with a valid signature, such as Discord or a game | Left in place. Probably a false alarm. You decide |
| Exact copy of such a program without the signature | The same. Compared byte for byte |
| Alarm that also hit validly signed programs in this scan | Left in place. Maybe a false alarm. You decide |
| Anything else | Moved to quarantine on the stick |

A signature proves who made a program and that nobody changed it, but not that it is harmless: malware has been signed too. The results show the name in the signature. If you do not know it, or did not expect the program there, tick the file and move it to quarantine. With a network connection, certificates that were withdrawn are refused.

To review everything first, untick **Move malware to quarantine when the scan ends**.

If a Windows system file is infected or replaced, open Command Prompt as administrator in Windows and run `DISM /Online /Cleanup-Image /RestoreHealth`, then `sfc /scannow`.

### Known false alarm: Win.Packed.Mikey-9859688-0

This ClamAV signature also detects harmless programs built on Chromium, usually `libcef.dll` or the main program of an Electron app. We found it on validly signed files from Steam, Discord, OBS Studio, Streamlabs, EVE Online, Teamfight Tactics and others. The signature only looks for five short pieces of machine code, 6 to 13 bytes each, anywhere in a Windows program. Very large programs can contain all of them by chance (checked with ClamAV 1.4.6, daily 28227). We reported this false positive to ClamAV on 31 December 2026, with a small excerpt of Steam's `libcef.dll` that triggers the same alarm.

Until ClamAV changes the signature, these files are still listed. Since version 1.3.0, those with a valid signature stay in place. Do not ignore every detection with this name: check who signed the file. If an older version moved such a file, you can restore it in the **Quarantine** tab.

### Quarantine

Files are copied to a separate partition on the stick, scrambled so that they cannot run, and checked. Only then is the original deleted. In the **Quarantine** tab you can restore a file to its original place or delete it permanently. The scrambling prevents accidents. It is not encryption, because the key is stored next to the file.

### System file check

A file counts as genuine only if its contents are proven: it matches `windows-system-files.txt` (15,939 files from Windows 11), or Microsoft's signature on it is valid. The signatures are read from the file itself or from the catalogs of the scanned Windows, so other Windows versions work too. A system file's name alone only protects it from being moved.

Drivers from other companies are not treated as Windows files, even when Microsoft has certified them.

## The desktop

Files saved on the desktop are kept on the stick, in the `Desktop` folder of its second partition. **Programs** in the menu has the scanner, a file manager, a web browser (GNOME Web), a text editor, a terminal, a package manager, firewall settings and GParted. **Ctrl+Alt+Delete** opens the task manager NeoHtop.

- **Package manager (Synaptic):** programs you install are kept on the stick and set up again at every start, after a check of Debian's signature. They appear in the menu, and you can choose a desktop icon. Updates of the kernel and of other parts needed for starting are not kept. They come with new versions of ZeroSector Scanner.
  Programs are set up again only as a complete set. If saving was interrupted, a package is missing or they do not fit together, none is installed and a message tells you. **Remove installed programs** in the menu deletes them all from the stick.
- **GParted** can erase disks. The write protection of the computer's disks is off while it is open.

**Turn off** and **Restart** also work during a scan. They stop it first.

## Users, password and firewall

- The desktop runs as the normal user `zero`. Only the scanner has full rights, because it must read every disk. The browser has its own user, who cannot read your files, the disks or the quarantine. Its downloads are moved to `Downloads` on the desktop when you close it.
- Synaptic, GParted, firewall settings and `sudo` in the terminal ask for the **administrator password**, which you choose at the first start or in the scanner's Settings. Its hash is saved on the stick, so do not use a password you use elsewhere.
- If you forget the password, choose a new one in Settings. Saved network logins are deleted then, because only the old password opens them.
- The **firewall** blocks all incoming connections and starts before the network does. In **Firewall settings** you can open single ports.
- NeoHtop has no network access, because it reports every start to its makers.

All programs share one screen, so a malicious program you install yourself could still imitate clicks in the scanner window. Install only programs you trust.

### Saved network logins

With **Remember this login** ticked, user name and password of a network share are kept on the stick. They are encrypted (AES-256-GCM) with a key made from your administrator password, so you need an administrator password first. After a restart, enter it once in **Add network share...**, and the login is filled in when you choose the computer or share. To delete a login, connect once without the tick. Anyone with the stick can try to guess the password, so use a long one.

## Protection against tampering

Before every scan, the engine files are compared with their recorded SHA-256 checksums, and ClamAV's digital signature on every database file is checked. If something is wrong, the scan does not start. The report lists the checksums of the databases. Extra signature files are ignored unless you allow them in Settings.

This finds damage and changes to the engine or the database. It cannot protect against someone who rewrites the whole stick, so keep it in a safe place.

## Updates

With a network cable, USB network adapter or USB tethering:

- **Signatures** are updated at every start and with **Update signatures**, and saved on the stick.
- **Everything else** is checked at every start and with **Check for updates**: ZeroSector Scanner itself, the ClamAV engine, NeoHtop and the Debian packages. One window lists what is new, and nothing is installed unless you agree. You can turn off the check at the start in Settings.
- **ZeroSector Scanner:** new versions come from the releases on GitHub. The scanner accepts only those signed with the key of this project. The previous version stays on the stick until the next update, as **Previous version** in the start menu.
- **NeoHtop** comes from its releases on GitHub and is checked against the checksum published there.
- **The ClamAV engine:** The packages come from Debian, are checked against Debian's signature at download and at every start, and are saved on the stick. If a check fails, the built-in engine is used.

Debian tests new ClamAV versions first, so they can arrive some time after ClamAV publishes them. Wi-Fi is not supported.

The stick can also be updated from Windows, without erasing it:

```powershell
.\Update-Stick.ps1
```

It uses `zerosector-scanner-update.zip`, which the build creates, and keeps the quarantine, your files, reports and settings. In the rare case that the start code changed, it asks you to write the full image instead.

## Requirements

- A 64-bit Intel or AMD PC with UEFI or legacy BIOS, and at least 4 GB of memory.
- On some newer PCs, Secure Boot only accepts the stick after you allow the **Microsoft 3rd-party UEFI CA** in the firmware settings. Changing Secure Boot settings can make Windows ask for the BitLocker recovery key, so have it ready.

The desktop uses 1920x1080 when the PC offers it, and otherwise another mode.

## What it reads

- NTFS, including files compressed by Windows (CompactOS), FAT32 and exFAT
- ext2, ext3, ext4, XFS, Btrfs and F2FS. `.snapshots` folders are skipped
- BitLocker, LUKS, LVM and Linux software RAID
- Windows dynamic disks: simple, spanned, striped and mirrored. Mirrored disks are only read
- SATA, NVMe, USB, SD, eMMC and Intel VMD disks, and Windows (SMB) network shares

ReFS, Storage Spaces, dynamic RAID 5, ZFS, Bcachefs and Apple disks are not supported. The report lists them as not scanned.

Disks are read-only while they are scanned. After an unclean shutdown, a Linux journal is replayed in memory, not on the disk. A disk becomes writable only while files are moved to quarantine or restored.

## Limits

- A clean result means that no *known* malware was found in the files that were scanned. Boot sectors, firmware and memory are not checked.
- Files over 500 MB, and very complex archives, are listed as not fully scanned.
- `pagefile.sys`, `hiberfil.sys` and `swapfile.sys`, which hold Windows' memory, are skipped.
- OneDrive files that exist only online cannot be scanned.
- **INCOMPLETE** in a report means that something was not scanned. The report says what.

## Build

In PowerShell on Windows 11 with WSL:

```powershell
.\Build.ps1 -Test
```

The image is saved in the folder named in `output-folder.txt`, or next to `Build.ps1` if there is no such file. In the same way, `build-location.txt` names the folder for the build environment.

This uses a separate Debian environment named `ZeroSectorBuild` and leaves other WSL distributions alone. Remove it with `wsl --unregister ZeroSectorBuild`. The tests run virtual machines and need about 8 GB of free memory.

To publish a version, run `.\Release.ps1 -Notes "What is new"` after the build. It signs the update and tells you which three files belong in the GitHub release. The secret key is in the folder `signing-key` of the build location. Keep a backup of it and never publish it: without it, existing sticks accept no more updates. For your own version, delete `overlay/usr/share/zs-scanner/release-key.pub`, so that a new key is made, and change the address in `selfupdate.py`.

`modules.keep` lists which kernel modules stay. Modules are removed whole and never altered, because changing one would break its signature. Package versions are in `live/packages.txt` on the stick.

## Licences and giving copies to others

ZeroSector Scanner's own code is licensed under the [GNU General Public License, version 2](LICENSE) only.

ZeroSector Scanner includes ClamAV, the Linux kernel and other free software. Most of it is under the GNU General Public License, which allows you to pass it on if you include the licences and make the source code available. The `licenses` folder on the stick contains the licences, a written offer for the source code, and the exact versions.

Before you give the image to anyone else:

1. Create `distributor.txt` next to `Build.ps1` with your name and a contact address, and rebuild. It appears in the source offer.
2. Save the source code, and keep it for at least three years:

```powershell
wsl -d ZeroSectorBuild -u root --cd . -e bash sources.sh /root/work/build/stage/licenses ./sources
```

NeoHtop is under the MIT licence. ClamAV is a trademark of Cisco Systems, Inc. ZeroSector Scanner is not affiliated with Cisco, Microsoft or Debian.
