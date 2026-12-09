# ss_collector

Data collector for screenshares. Version 0.11.0.

It is published so it can be used during screenshares to collect data from computers, which is later used to build a baseline of what is normal. It contains no detections: it only collects the data and saves it to a zip file.

## What it collects

- Running processes, loaded drivers and services.
- PnP devices (PCI, USB, display and storage), including ones no longer connected, with their properties and assigned resources.
- Physical disks: model, serial number, firmware, bus and the controller they are attached to.
- Protections: Kernel DMA Protection, Code Integrity, ACPI tables (DMAR and IVRS raw), and BIOS and motherboard from SMBIOS.
- TPM PCRs and boot log.
- NTFS: `$MFT`, USN Journal and `$LogFile`, and the raw `$I30` indexes of key folders (each user's Temp, `Windows\Temp` and Prefetch).
- EFI system partition, read raw without mounting it.
- Registry hives, event logs, SRUM, Prefetch, Amcache, PCA, Measured Boot and setupapi logs, Defender logs, WER reports, scheduled tasks, PowerShell history and recent files.
- Crash dumps: the small ones automatically, the rest from a menu.
- Most of the above from existing shadow copies.

## Usage

Run it as administrator. When it finishes, it leaves a zip file in the Downloads folder.

## Building

Run `build.bat` (requires Visual Studio 2022 with the C++ tools).

## Licenses

Uses [miniz](third_party/miniz) for the zip file (MIT license, see `third_party/miniz/LICENSE`).
