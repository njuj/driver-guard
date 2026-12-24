# driver-guard

**Find the kernel drivers on your PC that attackers use to switch off antivirus.**

<p align="center"><img src="docs/banner.svg" width="100%" alt="driver-guard: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="driver-guard running in a terminal"/></p>

Ransomware gangs and RAT operators don't need their own kernel exploit. They drop a legitimately signed
but vulnerable driver (an old overclocking tool, a hardware monitor, an anti-cheat) and use it to kill
the antivirus, hide processes or read passwords from memory. This is "bring your own vulnerable driver",
and those drivers are often already on the PC, installed by a tuning utility years ago.

`driver-guard` lists every kernel driver Windows knows about and checks each one against
[LOLDrivers](https://www.loldrivers.io), the community catalogue of 700+ vulnerable and malicious
drivers. And because new BYOVD drivers appear faster than any catalogue, it also **reads what each driver
can do** (map physical memory, kill processes, touch other processes' memory, switch off kernel write
protection) and whether any program can ask it to: it finds weapon-shaped drivers no list knows yet.

```
$ driver-guard
 driver-guard 0.2.0  ·  440 drivers (171 running)  ·  LOLDrivers 713 entries, 0 days old
 vulnerable driver blocklist: on  ·  memory integrity: on
 not administrator: drivers loaded without a service entry are not listed

 HIGH     cpuz159_x64.sys  service cpuz159, running
          C:\WINDOWS\temp\cpuz159\cpuz159_x64.sys
          • BYOVD candidate: any program can ask it to map physical memory
            no catalogue lists this build, but it has what attack tools look for in a driver: a device
            ordinary programs can open by name (no access list), and kernel primitives behind it. Keep
            it only if you use the hardware or tool it came with; it also can: write CPU model-specific
            registers
          • driver kept in a folder ordinary programs can write to
            any program can swap this file, and drivers belong in Windows\System32\drivers or the driver
            store
            CPUID · CPUID service · 6.1.7600.16385 built by: WinDDK · signed by Microsoft Windows
            Hardware Compatibility Publisher

 MEDIUM   RTCore64.sys  service RTCore64, running
          C:\Program Files (x86)\MSI Afterburner\RTCore64.sys
          • BYOVD candidate: any program can ask it to map physical memory
            this exact build is not listed, but an earlier one with the same name is a known weapon
            (https://www.loldrivers.io/drivers/275c80c5-a67c-4536-b29e-4e481242cb01/), and this one
            still has what made it one: a device ordinary programs can open by name (no access list),
            and kernel primitives behind it. Keep it only if you use the hardware or tool it came with;
            it also can: write CPU model-specific registers
            signed by MICRO-STAR INTERNATIONAL CO., LTD.

 LOW      brynhildr.sys  service atvi-brynhildr_steam, stopped, start: manual
          C:\Program Files (x86)\Steam\steamapps\common\Call of Duty Modern Warfare\brynhildr.sys
          • BYOVD candidate: any program can ask it to switch off kernel write protection (CR0) and map
            physical memory and kill any process
            no catalogue lists this build, but it has what attack tools look for in a driver: a device
            ordinary programs can open by name (no access list), and kernel primitives behind it. Keep
            it only if you use the hardware or tool it came with; it also can: write CPU model-specific
            registers
            Activision Blizzard, Inc. · Brynhildr Driver · 1.0.0.0 · signed by Activision Publishing Inc
 1 high  8 medium  1 low
```

(A real run on the author's PC, trimmed to three drivers. None of these builds is in LOLDrivers, yet each
one hands any program a kernel primitive: a CPU-Z driver loaded from a world-writable folder, MSI
Afterburner's RTCore64, and a game anti-cheat that can kill processes and turn off CR0 write protection.)

## What it checks

| Check | Why it matters |
|---|---|
| **LOLDrivers by file hash** (SHA-256, SHA-1, MD5) | the exact file is a known weapon |
| **LOLDrivers by Authenticode hash** (SHA-256, SHA-1) | the hash Windows itself uses: it ignores the signature and checksum, so a known driver re-signed or padded by an attacker still matches |
| **What the driver can do** (its imports and code) | a device any program can open by name, with physical memory mapping, process killing, cross-process memory access or a CR0 write behind it: the shape of every BYOVD driver, listed or not |
| Malicious vs vulnerable | a malicious match is malware on your PC; a vulnerable one is a door any program can use |
| Running or only installed | a loaded vulnerable driver is usable right now |
| Same name, different build | usually a fixed version; reported so you keep it updated |
| Signature (Windows' own verdict, catalog-signed files too) | unsigned or altered drivers |
| Location | a driver in Temp, a user folder or ProgramData can be swapped by any program |
| Odd names | no `.sys` extension, random hex names: how some tools and droppers hide drivers |
| Running driver whose file is gone | rootkits delete their file after loading |
| Blocklist and memory integrity | whether Windows would refuse a known vulnerable driver at all |

**How the capability check works.** A driver is only a weapon when two things meet: user mode can reach it,
and it does something dangerous on request. `driver-guard` reads the import table and the code of each
driver. *Reachable* means it creates a symbolic link to its device without an access list
(`IoCreateSymbolicLink` without `IoCreateDeviceSecure`). *Dangerous* means `MmMapIoSpace`, `ZwTerminateProcess`,
`MmCopyVirtualMemory`, `KeStackAttachProcess`, `\Device\PhysicalMemory` or `mov cr0` in its code. Plug and Play
hardware drivers (GPU, audio, storage) are left out: they map physical memory for good reasons, and user mode
reaches them through device interfaces whose access the device class controls. Windows' own drivers are
left out too, when Windows says their signature is valid: a certificate that only calls itself "Microsoft
Windows" does not count.

Measured on a real PC: of 440 drivers, it flagged 10. Nine are small "I/O library" drivers from tuning,
RGB and monitoring tools (RTCore64, AsIO3, MsIo64, NTIOLib, IOMap64 and three CPU-Z builds among them), the
families BYOVD attacks use. The tenth is a game anti-cheat. The NVIDIA and Realtek drivers, which also map
physical memory, were correctly left alone.

The Authenticode hash is computed by `driver-guard` itself and tested against Windows'
`Get-AppLockerFileInformation` on real system drivers.

## Use

```
driver-guard                       # every driver on this PC
driver-guard C:\suspicious\        # driver files or folders (works on Linux and macOS too)
driver-guard --json                # machine-readable
driver-guard --all                 # also informational findings
driver-guard --update              # refresh the LOLDrivers catalogue
driver-guard --offline             # never download
driver-guard --db drivers.json     # a LOLDrivers drivers.json you already have
```

Exit codes: `0` nothing at `--fail-on` level (default `high`) or worse, `1` found, `2` could not run: a bad
option, a named path that does not exist (nothing is checked then), checking this PC on a system other than
Windows, or an unexpected error (a bug: Python's traceback, escaped, on stderr). A file that exists but cannot be
read, or is not a valid driver image, is a `low` finding, not an error. A folder with no drivers in it gives
`0 drivers` and exit `0`.
The catalogue (about 36 MB) is downloaded once and kept as a small index in
`%LOCALAPPDATA%\driver-guard`.

Run it as administrator to also see drivers loaded without a service entry. Without it, every driver service
whose registry key the user can open is checked: Windows' service list (WMI) leaves some out for a standard
user (on one Windows 11 machine 4 of 450: two whose access list refuses the user, the file-system recognizer and
one third-party kernel driver), so driver-guard reads the registry too and lists those with state `Unknown`.
A service key the user cannot open stays unseen (there were none on that machine).

```
pip install git+https://github.com/njuj/driver-guard
```

or `python -m driverguard` from a clone. Python 3.10+, no dependencies.

## How sure it is

Every finding in `--json` says how sure it is (`confidence`) and why (`evidence`). Confidence is about the
claim in the title; severity is about how much it matters.

| Confidence | When |
|---|---|
| confirmed | a file or Authenticode hash match; Windows' own signature verdict; a running driver whose file is gone; a registry setting |
| suspicious | the BYOVD shape (the evidence lists the imports and code offsets behind each capability); a driver in a folder ordinary programs can write to, judged by its path |
| weak | the same file name as a listed driver with no matching hash; an odd extension or a random-looking name |

A match on a LOLDrivers entry that LOLDrivers has not verified says so in its evidence. The JSON is
`schema_version: 2`; next to 0.2.0's fields it adds `catalogue` (entries and age, or `null` when none was
used), `authentihash_sha1`, `loldrivers.verified`, `capabilities.evidence`, `capabilities.complete`, and
`confidence` and `evidence` on each finding.

## If it finds something

- **Vulnerable driver:** uninstall or update the program that installed it, then turn on
  Windows Security → Device security → Core isolation → *Microsoft Vulnerable Driver Blocklist*
  (and *Memory integrity*).
- **Malicious driver:** the PC is compromised. Back up your files and reinstall Windows.

`driver-guard` changes nothing on the system: it only reads.

## Safety and limits

* **Read-only.** It never loads, unloads, starts or stops a driver and never opens a handle to one. It reads
  driver files as data, asks Windows for its driver services, loaded module names and signature verdicts,
  and reads three registry values.
* **No logins to other machines.** A driver service or loaded module whose path is on a share (`\\host\share`,
  `\??\UNC\...`, a drive letter mapped to a share) or another `\\?\`/`\\.\` form is never opened or sent for a
  signature check: opening it would log this account in to that host over SMB. It is reported instead
  (`medium` if it is running, `low` if not), and its hashes, catalogue match and signature stay unknown.
  Files you name on the command line are read wherever they are.
* **Bounded work on forged files.** Driver files are attacker-controlled input, so what their headers
  ask for is bounded:

  | Limit | Value |
  |---|---|
  | driver file read | 512 MB (the largest driver on the test PC, an NVIDIA display driver, is 98 MB); a bigger file is reported at `low` as not read; only the file's own size is allocated (a live scan of this PC's 446 drivers peaked at 121 MB, 539 MB before) |
  | sections read for capabilities | 96, the Windows loader's own limit; overlapping code sections are searched once |
  | import descriptors and entries | 16,384 (Windows' tcpip.sys has 818 imports); a longer table, or one that points outside the file's data, is reported at `low`: what the driver can do was not fully read |
  | Authenticode hash | not computed when the file is not a PE image, its headers or a section run past the end of the file, or the sections together cover more than the file; reported at `low` as *not a valid driver image* (the file hashes are still matched) |
  | catalogue download | 128 MB |

  Measured on forged files before and after these limits: a 4.8 MB driver with 20,000 sections that all
  cover the file took 86 s to hash (0.01 s now); 96 code sections over a 32 MB file took 23 s to
  search (0.19 s); a 300 MB catalogue answer took 10.7 s and 7.4 GB of memory (refused in 0.16 s).
* **The catalogue** comes over HTTPS from loldrivers.io only. Entries with missing ids or values of the
  wrong type are skipped, not fatal; a file that is not a LOLDrivers catalogue, or lists no drivers, is
  reported as an error. If `--update` fails, the cached catalogue is used and the run says so. With no
  catalogue at all, the report ends with "not checked against LOLDrivers", never "no known vulnerable
  drivers", and the JSON has `"catalogue": null`.
* **Terminal safety.** Paths, service names, a driver's version information, signer names and catalogue
  text, and catalogue error messages, are printed with control characters, bidi or invisible marks, lone surrogates and code points unassigned in the running Python's Unicode escaped (`\x1b`, `\u202e`, `\u2065`): a file
  or service name cannot move the cursor, retitle the terminal, hide a line or reverse a name. The JSON
  output escapes them as JSON does.
* **Known limitations.**
  - The capability check is static. A driver that finds its kernel functions at run time
    (`MmGetSystemRoutineAddress`) or is packed shows none of them, and a flagged driver may still check
    who calls it in code `driver-guard` does not follow.
  - LOLDrivers publishes no signature for its catalogue, so its integrity rests on HTTPS. The cached index
    is in the user's profile, where any program running as that user can change it.
  - A catalogue answer under the 128 MB limit is parsed in memory: 126 MB of empty entries took 3.2 GB.
  - Without a catalogue the exit code still only reflects findings: `0` does not mean the hashes were
    checked. Read `catalogue` in the JSON.
  - The location check goes by the path (Temp, a user folder, ProgramData); it does not read the
    folder's access list.
  - The FIFO test runs on Linux and macOS only (Windows has no FIFOs in the file system).
  - The share check reads the path and the drive type. A local folder that is a symbolic link to a share
    is not caught (making one needs administrator rights or Developer Mode).

## Tests

```
python -m unittest discover -s tests -t . -v
```

Catalogue lookups and every rule are tested against a made-up catalogue. The capability reader is tested on
minimal driver images built in the test (an open device with each weapon, an access list, a PnP driver, a
`wrmsr` byte pair alone, a Windows-signed driver) and on 400 randomly damaged files; on Windows the Authenticode
hash is checked against Windows' own on real drivers, and the live inventory is read. `tests/test_hostile.py`
holds forged drivers (overlapping sections, import tables past the limit or behind 64 descriptors), damaged
catalogues, a catalogue server answering more than the limit, names carrying terminal escapes and bidi
marks, a service on a share (every file call is recorded; the share's name never resolves), 1,500 more seeded
random damages for the Authenticode hash, and 50 seeded re-signings that must leave it unchanged.

## License

MIT
