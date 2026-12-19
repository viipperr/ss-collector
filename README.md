# ss_collector

Data collector for screenshares. Version 0.12.0.

It is published so it can be used during screenshares to collect data from computers, which is later used to build a baseline of what is normal. It contains no detections: it only collects the data and saves it to a zip file.

## What it collects

- Running processes, loaded drivers and services.
- PnP devices (PCI, USB, display, storage, ACPI and ROOT), including ones no longer connected, with their properties and assigned resources.
- Physical disks: model, serial number, firmware, bus and the controller they are attached to.
- Protections: Kernel DMA Protection, Code Integrity, ACPI tables (DMAR, IVRS and TPM2 raw).
- Hardware from SMBIOS (BIOS, system, motherboard, processors and memory) and `HARDWARE\DESCRIPTION\System`.
- Secure Boot: UEFI variables (SecureBoot, SetupMode, PK, KEK, db and dbx), the state reported by the kernel and `SecureBoot\State`.
- TPM: PCRs 0 to 23 in every active bank, boot log, and the EK, manufacturer and firmware read from the TPM.
- NTFS: `$MFT`, USN Journal and `$LogFile`, and the raw `$I30` indexes of key folders (each user's Temp, Desktop and Downloads, `Windows\Temp`, Prefetch, Program Files and Program Files (x86)).
- EFI system partition, read raw without mounting it.
- Registry hives, event logs, SRUM, Prefetch, Amcache, PCA, Measured Boot and setupapi logs, Defender logs and quarantine, WER reports, scheduled tasks, PowerShell history and recent files.
- AnyDesk, RustDesk, TeamViewer and Parsec logs.
- IDs of the Discord, Discord PTB and Discord Canary accounts (no token and no messages).
- DLLs with the name of a System32 or SysWOW64 DLL outside those folders: all of them are listed, and the ones without a valid signature, WHQL-signed or Trusted Signing-signed are copied.
- Crash dumps: the small ones automatically, the rest from a menu.
- Most of the above from existing shadow copies.

## Usage

Run it as administrator. When it finishes, it leaves a zip file in the Downloads folder.

## Building

Run `build.bat` (requires Visual Studio 2022 with the C++ tools).

## Licenses

Uses [miniz](third_party/miniz) for the zip file (MIT license, see `third_party/miniz/LICENSE`).
