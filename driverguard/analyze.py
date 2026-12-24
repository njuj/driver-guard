"""Judging drivers: what each one is, whether it is a known weapon, and what about it is out of place."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field

from . import caps as capslib
from . import pe
from .lol import Catalogue, Entry

SEVERITIES = ["critical", "high", "medium", "low", "info"]
MAX_FILE = 512 * 2**20          # five times the largest driver measured (an NVIDIA display driver, 98 MB)


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""
    confidence: str = ""            # confirmed | suspicious | weak: how sure the title is, not how bad
    evidence: list[str] = field(default_factory=list)


@dataclass
class Driver:
    path: str
    service: str = ""
    display: str = ""
    state: str = ""                 # Running | Stopped | Unknown (registry only) | "" (a file given on the command line)
    start: str = ""
    loaded: bool = False            # in the kernel's module list (administrator only)
    remote: bool = False            # the system names a share or device path: never opened (no SMB login to it)
    exists: bool = False
    hashes: dict | None = None
    auth: str | None = None
    auth_sha1: str | None = None
    sig: dict | None = None
    match: tuple[Entry, str] | None = None
    caps: capslib.Caps | None = None
    image_error: str | None = None  # why the Authenticode hash could not be computed
    findings: list[Finding] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.loaded or self.state == "Running"

    @property
    def filename(self) -> str:
        return re.split(r"[\\/]", self.path)[-1]

    @property
    def worst(self) -> str:
        return min((f.severity for f in self.findings), key=SEVERITIES.index, default="")


def device_path(path: str) -> bool:
    """A path in the device namespace (\\\\.\\, \\\\?\\ or \\??\\ not followed by a drive letter): not a file. Even
    os.stat opens it on Windows, which for \\\\.\\pipe\\x connects to the pipe's server, so it is never touched."""
    p = path.replace("/", "\\")
    return bool(re.match(r"(\\\\[?.]|\\\?\?)\\(?![A-Za-z]:\\)", p))      # \\.\C:\x.sys is a file, as in on_network


def _not_read(d: Driver, mode: int, size: int) -> bool:
    if not stat.S_ISREG(mode):
        # a driver path naming a device, pipe or folder is odd, and nothing about it was checked: shown, not hidden
        d.findings.append(Finding("low", "not a regular file, not read", "not hashed or checked against LOLDrivers",
                                  "confirmed"))
    elif size > MAX_FILE:
        d.findings.append(Finding("low", f"not read: {size / 2**20:.0f} MB, over the {MAX_FILE // 2**20} MB limit",
                                  "not hashed or checked against LOLDrivers", "confirmed"))
    else:
        return False
    d.exists = True
    return True


def read(d: Driver, catalogue: Catalogue | None) -> None:
    if d.remote:
        return
    if device_path(d.path):
        _not_read(d, 0, 0)                               # mode 0: not a regular file, without asking the device
        return
    try:
        st = os.stat(d.path)
        if _not_read(d, st.st_mode, st.st_size):
            return
        # the file can be swapped or grow after the check: a FIFO must not block open(), and the read is bounded
        fd = os.open(d.path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
        with open(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if _not_read(d, st.st_mode, st.st_size):
                return
            data = f.read(st.st_size + 1)                    # not MAX_FILE + 1: Python reserves what it is asked for
            if len(data) > st.st_size:                       # it grew since fstat: read on, still bounded
                data += f.read(MAX_FILE + 1 - len(data))
        if _not_read(d, st.st_mode, len(data)):
            return
    except OSError as e:
        d.exists = os.path.exists(d.path)
        if d.exists:
            d.findings.append(Finding("low", "could not read the file",               # shown: nothing was checked
                                      f"{e}; not hashed or checked against LOLDrivers", "confirmed"))
        return
    d.exists = True
    d.hashes = pe.file_hashes(data)
    try:
        auth = pe.authentihashes(data)
        d.auth, d.auth_sha1 = auth["sha256"], auth["sha1"]
    except pe.PEError as e:
        d.auth, d.image_error = None, str(e)
    d.caps = capslib.capabilities(data)
    if catalogue:
        d.match = catalogue.by_hash(d.hashes, d.auth, d.auth_sha1)


def _location(path: str) -> str | None:
    p = path.lower().replace("/", "\\")
    if re.search(r"\\(temp|tmp|downloads|desktop)\\", p) or re.match(r"^[a-z]:\\users\\", p):
        return "high"
    if re.match(r"^[a-z]:\\programdata\\", p):
        return "medium"
    return None


def _windows_own(d: Driver) -> bool:
    sig = d.sig or {}
    return sig.get("status") == "Valid" and "CN=Microsoft Windows," in (sig.get("signer") or "") + ","


def judge(d: Driver, catalogue: Catalogue | None) -> None:
    f = d.findings
    where = "loaded right now" if d.running else ("installed, not running" if d.service else "on disk")
    c = d.caps
    can = f" It can: {c.describe()}." if c and c.found else ""
    if d.match:
        entry, how = d.match
        why = [f"{how} with LOLDrivers {entry.id}" +
               ("" if entry.verified else " (an entry LOLDrivers has not verified)")]
        if entry.category.lower().startswith("malicious"):
            f.append(Finding("critical", f"MALICIOUS driver (LOLDrivers: {entry.names[0] if entry.names else entry.id})",
                             f"{how}; {where}. This file is malware, not a buggy driver.{can} {entry.link}",
                             "confirmed", why))
        else:
            use = entry.usecase or "abused by attackers"
            f.append(Finding("high" if d.running else "medium",
                             f"known vulnerable driver: {use}",
                             f"{how}; {where}. Any program on this PC can use it to reach the kernel: "
                             f"kill antivirus, hide, read passwords from memory.{can} {entry.link}", "confirmed",
                             why))
    candidate = bool(c and not d.match and c.byovd and not _windows_own(d))
    same = catalogue.by_name(d.filename) if catalogue and d.exists and not d.match else None
    if same and not candidate:
        f.append(Finding("info" if _windows_own(d) else "low",
                         "same file name as a known vulnerable driver, but not a listed build",
                         f"most likely a fixed version: keep the program that installed it updated; {same.link}",
                         "weak", [f"file name listed in LOLDrivers {same.id}; no hash matches"]))

    if candidate:
        f.append(Finding("medium" if d.running else "low",
                         "BYOVD candidate: any program can ask it to " + " and ".join(capslib.WORDS[w] for w in c.weapons),
                         ("this exact build is not listed, but an earlier one with the same name is a known weapon "
                          f"({same.link}), and this one still has what made it one: a device "
                          if same else "no catalogue lists this build, but it has what attack tools look for in a driver: a device ") +
                         "ordinary programs can open by name (no access list), and kernel primitives behind it. "
                         "Keep it only if you use the hardware or tool it came with" +
                         (f"; it also can: {capslib.WORDS['msr']}" if "msr" in c.found else ""),
                         "suspicious", c.evidence + ([f"file name listed in LOLDrivers {same.id}"] if same else [])))
    if d.image_error:
        f.append(Finding("low", f"not a valid driver image: {d.image_error}",
                         "its Authenticode hash could not be computed, so LOLDrivers was matched by file hash only" +
                         ("" if c else ", and what it can do was not read"), "confirmed"))
    if c and c.gap:
        f.append(Finding("low", c.gap, confidence="confirmed"))

    if d.sig and not d.match:
        status, signer = d.sig.get("status", ""), d.sig.get("signer", "")
        why = [f"Windows Authenticode verdict: {status}"]
        if status == "NotSigned":
            f.append(Finding("high" if d.running else "medium", "not signed",
                             "Windows refuses unsigned drivers unless signing checks were weakened", "confirmed", why))
        elif status == "HashMismatch":
            f.append(Finding("high", "signature does not match the file", "the file was changed after signing",
                             "confirmed", why))
        elif status and status != "Valid":
            f.append(Finding("low", f"signature not trusted ({status})", signer, "confirmed", why))

    if d.remote:
        f.append(Finding("medium" if d.running else "low", "driver file on a network share or device path: not opened",
                         f"{d.path}. Drivers belong on the system disk; reading it would send this account's "
                         "Windows credentials to the host it names, so it was not hashed, checked against "
                         "LOLDrivers or verified", "suspicious",
                         [f"{'service' if d.service else 'module'} path is not a local file: {d.path}"]))
    elif d.exists:
        risk = _location(d.path)
        if risk:
            f.append(Finding(risk, "driver kept in a folder ordinary programs can write to",
                             "any program can swap this file, and drivers belong in Windows\\System32\\drivers "
                             "or the driver store", "suspicious",
                             ["judged by the path; the folder's access list is not read"]))
        stem, _, ext = d.filename.rpartition(".")
        if device_path(d.path):
            pass                                         # a pipe or device: its name is not a file name
        elif ext.lower() not in ("sys", "dll"):
            f.append(Finding("low", f"driver file without a .sys extension (.{ext or 'none'})", confidence="weak"))
        elif re.fullmatch(r"[0-9a-f]{8,}", stem.lower()):
            f.append(Finding("low", "random-looking file name", confidence="weak"))
    elif d.service:
        if d.running:
            f.append(Finding("high", "running, but its file is gone",
                             "a driver that deletes itself after loading is a rootkit habit", "confirmed",
                             ["listed as running; the file at its service path does not exist"]))
        elif d.start not in ("Disabled",) and d.path:
            f.append(Finding("info", "service left behind by an uninstalled program", d.path, "confirmed"))


def hardening(h: dict) -> list[Finding]:
    out = []
    if h.get("blocklist", "").startswith("off"):
        out.append(Finding("medium", "Microsoft's vulnerable driver blocklist is off",
                           "Windows Security → Device security → Core isolation → "
                           "Microsoft Vulnerable Driver Blocklist", "confirmed", [f"blocklist: {h['blocklist']}"]))
    if h.get("memory_integrity") == "off":
        out.append(Finding("info", "memory integrity (HVCI) is off",
                           "with it on, Windows enforces the blocklist and blocks many kernel exploits; "
                           "Core isolation → Memory integrity (some old drivers stop it from turning on)",
                           "confirmed", ["HypervisorEnforcedCodeIntegrity Enabled is not 1"]))
    return out


def scan_files(paths: list[str]) -> list[Driver]:
    out = []
    for p in paths:
        if not device_path(p) and os.path.isdir(p):
            for root, _, files in os.walk(p):
                out += [Driver(os.path.join(root, n)) for n in sorted(files)
                        if n.lower().endswith((".sys", ".bin", ".dat", ".tmp")) or "." not in n]
        else:
            out.append(Driver(p))
    return out


def run(drivers: list[Driver], catalogue: Catalogue | None, signatures: dict | None) -> list[Driver]:
    for d in drivers:
        read(d, catalogue)
        if signatures is not None:
            d.sig = signatures.get(d.path.lower())
        judge(d, catalogue)
    return drivers
