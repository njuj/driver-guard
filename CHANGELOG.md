# Changelog

## Unreleased

### Changed
- `--version` prints `driver-guard 0.3.0`, the tool's name and version, as regtrace, evtx-hunter and panoptes do;
  before it printed the bare version.

### Security
- A usage error printed the argument argparse quotes back raw: an unknown option such as a file name that starts with
  `-` could carry terminal escapes or bidi marks to stderr. The error text is now escaped like the rest of the output.
- An import descriptor whose thunks or names point outside the file's data no longer ends the import walk: the
  next descriptors are still read, so a weapon imported after a damaged descriptor is still seen (the table is
  still reported as not fully read). Stopping at the first one hid a BYOVD candidate.
- A relative driver ImagePath other than `system32\...` (for example `drivers\x.sys`) is resolved against
  SystemRoot, as Windows does; it was looked up in the current folder. None on the test PC.
- A driver file that exists but cannot be read (locked, or its access list refuses the user) is now a `low`
  finding, "could not read the file ... not hashed or checked against LOLDrivers". It was `info`, hidden without
  `--all`, so the report showed the driver with no word that it was never checked.
- A driver path that names something other than a regular file (a folder, a device, a pipe) is now `low` too,
  "not a regular file, not read ... not hashed or checked against LOLDrivers", for the same reason; it was `info`.
  A device-namespace path (`\\.\`, `//./`, `\\?\` or `\??\` not followed by a drive letter, such as a pipe; `\\.\C:\...`
  and `\\?\C:\...` are files and are read) is recognised by its form, gets no file-name findings, and is not even stat'ed: on Windows `os.stat` opens the path, which for `\\.\pipe\x` connected
  to the pipe's server (e1-terminal). Any other path is stat'ed first (which on Windows opens a handle briefly)
  and read only when it is a regular file.
- An import table that points outside the file's data (its directory, a descriptor's thunks or a name) is now
  reported at `low` as not fully read, like one past the entry limit. Before, the imports that could not be read
  were dropped without a word, so a weapon there went unseen. 943 real drivers of one Windows 11 PC read the same.
- A driver file that is not a valid PE image (not a PE, cut short, headers or a section past the end of the file,
  sections that together cover more than the file) is now reported at `low` as *not a valid driver image*: its Authenticode hash cannot be
  computed, so LOLDrivers was matched by file hash only, which the report did not say. Headers or a section past
  the end of the file used to give an Authenticode hash over bytes the file does not have. On 943 real drivers of
  one Windows 11 PC the hash is unchanged and none is newly refused.
- Reading a driver allocated the whole 512 MB read limit, whatever the file's size (Python reserves what
  `read(n)` asks for): a live scan peaked at 539 MB. It now reads the file's size, still bounded: 121 MB.
- An unexpected error (a bug) now exits 2, the documented error code, with Python's traceback escaped like the
  rest of the output. Before, it left main: exit 1, which means findings, and the traceback, which can quote
  the input, raw on stderr.
- Driver services that Windows' service list (WMI `Win32_SystemDriver`) does not show a standard user are now
  read from the registry and checked, with state `Unknown`. On one Windows 11 machine WMI listed 446 of 450
  driver services: two whose access list refuses the user, the file-system recognizer and one third-party kernel
  driver were left out, and a driver registered that way was never checked. The README said every registered
  service was.
- Terminal output also escapes lone surrogates (a Windows path may hold one; it printed as `?`) and code points
  unassigned in the running Python's Unicode (category Cn, for example U+2065), which a newer Unicode may make
  format characters. Private-use characters stay as they are. JSON output already escaped both.
- A driver service whose path named a share (`\\host\share\x.sys`) was opened, hashed and sent to
  PowerShell for its signature, which logs the account running driver-guard (usually an administrator) in to
  that host over SMB. Setting a service's path needs administrator rights or a service whose access list
  is too loose. Such paths are now reported (`medium` if running, `low` if not) and never opened.
  `\??\UNC\host\share` service paths were read as a relative `UNC\...` path; they now come out as the share.

## 0.3.0

### Security
- Overlapping sections: the Authenticode hash hashed every section the table named, so a 4.8 MB driver
  whose 20,000 sections all cover the file took 86 s. A section table that covers more bytes than the
  file holds now gets no Authenticode hash (0.01 s); its file hashes are still matched.
- The code search copied each executable section and searched it nine times: 96 sections over a 32 MB file
  took 23 s. Overlapping sections are now merged and searched in place (0.19 s), and a 200 MB driver
  peaks at 200 MB instead of 400 MB.
- Driver files over 512 MB are not read (reported at `low`, so a padded file is not silently skipped);
  devices and FIFOs are not opened, so a folder holding a FIFO no longer hangs the scan. The open file is
  checked again and read only up to the limit, so a file swapped or grown after the check changes nothing.
- The catalogue download was read whole: a 300 MB answer took 10.7 s and 7.4 GB of memory. Answers over
  128 MB are refused (0.16 s).
- A damaged or tampered catalogue crashed the run with a traceback (a number among the tags or hashes, an
  entry without an id, a file that is not a list); a cached index of the wrong shape did too. Bad entries
  are now skipped and the others kept; a file that is not a catalogue, or lists no drivers, is reported
  as an error and the run goes on without one.
- Terminal injection: a path, service name, signer, a driver's own version information (company,
  product) or catalogue text could carry escape sequences (retitle the terminal, clear the screen, hide
  a line with `ESC[8m`), a newline that forges a report line, or U+202E to reverse a file name. They are
  now escaped in the report, and in catalogue error messages, which can quote the server's answer.

### Detection
- A certificate whose subject only says "Microsoft Windows" counted as Windows' own: a driver signed
  that way with a self-made certificate (status `UnknownError`) or altered after signing (`HashMismatch`)
  lost its BYOVD finding. Windows' own now needs a signature Windows calls valid.
- Imports behind the 64th import descriptor were never read, so a driver could hide
  `IoCreateSymbolicLink` and `MmMapIoSpace` behind 64 harmless descriptors. Descriptors and entries now
  share one budget of 16,384; a table past it is reported at `low` as not fully read.
- Samples that LOLDrivers lists only by their SHA-1 Authenticode hash (6 of 2,417 samples, 5 drivers, in
  the December 2026 catalogue) were never matched; the SHA-1 Authenticode hash is now computed in the
  same pass.
- With no catalogue (offline, or the download failed) the report ended with "no known vulnerable or
  malicious drivers"; it now says it was not checked against LOLDrivers. A failed `--update` keeps the
  cached catalogue instead of dropping it.
- Every finding has a `confidence` (confirmed, suspicious, weak) and `evidence`: the hash and
  LOLDrivers entry behind a match (and whether LOLDrivers verified it), the imports and code offsets
  behind a BYOVD shape, Windows' signature verdict. A name-only match stays `low` and is `weak`.

### Known limitations
- The capability check is static: drivers that resolve kernel functions at run time or are packed show
  none, and a flagged driver may still check its caller in code that is not followed.
- LOLDrivers publishes no signature for its catalogue; the cached index is in the user's profile, where
  any program running as that user can change it.
- A catalogue answer under 128 MB is parsed in memory (126 MB of empty entries: 3.2 GB).
- Without a catalogue, exit code `0` does not mean hashes were checked; the JSON `catalogue` says.
- The location check goes by the path, not the folder's access list.
- The FIFO test runs on Linux and macOS only.

### Output
- JSON `schema_version: 2`, additive only: `catalogue`, `authentihash_sha1`, `loldrivers.verified`,
  `capabilities.evidence`, `capabilities.complete`, and `confidence` and `evidence` on each finding.
- The report's last line without a catalogue: "nothing out of place; not checked against LOLDrivers
  (no catalogue)".

## 0.2.0

- Find BYOVD drivers no catalogue lists yet: a device any program can open by name (no access list)
  with physical memory mapping, process killing, cross-process memory or a CR0 write behind it.

## 0.1.0

- LOLDrivers by file and Authenticode hash, signatures, locations, hidden drivers.
