"""The LOLDrivers catalogue (loldrivers.io): drivers known to be vulnerable or malicious, by file hash
and Authenticode hash. The 36 MB catalogue is reduced to a small hash index kept in the user's cache."""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

URL = "https://www.loldrivers.io/api/drivers.json"
MAX_DOWNLOAD = 128 * 2**20      # the catalogue was 36 MB in December 2026
HEX = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")


@dataclass
class Entry:
    id: str
    category: str              # "vulnerable driver" | "malicious"
    names: list[str]
    usecase: str
    description: str
    mitre: str
    verified: bool

    @property
    def link(self) -> str:
        return f"https://www.loldrivers.io/drivers/{self.id}/"


def cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") if sys.platform == "win32" else os.environ.get("XDG_CACHE_HOME")
    return Path(base or Path.home() / ".cache") / "driver-guard"


def _text(v) -> str:
    return v.strip() if isinstance(v, str) else ""


def _hash(v) -> str | None:
    v = _text(v).lower()
    return v if HEX.fullmatch(v) else None


def _list(v) -> list:
    return v if isinstance(v, list) else []


def build_index(catalogue: list) -> dict:
    """The hash index of a drivers.json. Entries without an id and values of the wrong type are skipped,
    so one damaged entry does not cost the others."""
    if not isinstance(catalogue, list):
        raise ValueError("not a LOLDrivers drivers.json (expected a list of drivers)")
    entries, hashes, names = {}, {}, {}
    for e in catalogue:
        if not isinstance(e, dict) or not _text(e.get("Id")):
            continue
        eid = _text(e["Id"])
        cmds = e.get("Commands") or {}
        if isinstance(cmds, list):
            cmds = cmds[0] if cmds else {}
        if not isinstance(cmds, dict):
            cmds = {}
        entries[eid] = {
            "category": _text(e.get("Category")), "names": [t for t in map(_text, _list(e.get("Tags"))) if t],
            "usecase": _text(cmds.get("Usecase")), "description": _text(cmds.get("Description"))[:300],
            "mitre": _text(e.get("MitreID")), "verified": str(e.get("Verified", "")).upper() == "TRUE"}
        for s in _list(e.get("KnownVulnerableSamples")):
            if not isinstance(s, dict):
                continue
            for key in ("MD5", "SHA1", "SHA256"):
                if h := _hash(s.get(key)):
                    hashes[h] = eid
            auth = s.get("Authentihash")
            for value in (auth.values() if isinstance(auth, dict) else ()):
                if h := _hash(value):
                    hashes["auth:" + h] = eid
        for t in entries[eid]["names"]:
            names.setdefault(t.lower(), eid)
    if not entries:
        raise ValueError("the catalogue lists no drivers")
    return {"built": time.time(), "entries": entries, "hashes": hashes, "names": names}


class Catalogue:
    def __init__(self, index: dict):
        try:
            self.entries = {k: Entry(k, v["category"], list(v["names"]), v["usecase"], v["description"],
                                     v["mitre"], bool(v["verified"])) for k, v in index["entries"].items()}
            if not (self.entries and isinstance(index["hashes"], dict) and isinstance(index["names"], dict)):
                raise ValueError
        except (KeyError, TypeError, AttributeError, ValueError):
            raise ValueError("not a driver-guard catalogue index") from None
        self.index = index

    @property
    def age_days(self) -> float:
        return (time.time() - self.index.get("built", 0)) / 86400

    def by_hash(self, hashes: dict[str, str], auth: str | None,
                auth_sha1: str | None = None) -> tuple[Entry, str] | None:
        for kind in ("sha256", "sha1", "md5"):
            if hit := self._entry("hashes", hashes[kind]):
                return hit, f"{kind.upper()} match"
        for a in (auth, auth_sha1):
            if a and (hit := self._entry("hashes", "auth:" + a)):
                return hit, "Authenticode-hash match (same code, different signature or padding)"
        return None

    def by_name(self, filename: str) -> Entry | None:
        return self._entry("names", filename.lower())

    def _entry(self, table: str, key: str) -> Entry | None:
        hit = self.index[table].get(key)
        return self.entries.get(hit) if isinstance(hit, str) else None

    def __len__(self) -> int:
        return len(self.entries)


def download(timeout: float = 120) -> list:
    req = urllib.request.Request(URL, headers={"User-Agent": "driver-guard"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD:
        raise ValueError(f"the catalogue download is larger than {MAX_DOWNLOAD // 2**20} MB")
    return json.loads(body)


def load(path: Path | None = None, update: bool = False, offline: bool = False, log=print) -> Catalogue | None:
    """A catalogue from a given drivers.json, else the cached index (fetched when missing or asked)."""
    if path:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return Catalogue(data if isinstance(data, dict) and "hashes" in data else build_index(data))
    cached = cache_dir() / "loldrivers-index.json"
    old = None
    if cached.exists():
        try:
            old = Catalogue(json.loads(cached.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
    if old and not update:
        return old
    if offline:
        return None
    log("fetching the LOLDrivers catalogue (loldrivers.io, about 36 MB, once) ...")
    try:
        index = build_index(download())
    except (OSError, ValueError) as e:
        if not old:
            raise
        log(f"could not update the LOLDrivers catalogue ({e}); using the cached one, {old.age_days:.0f} days old")
        return old
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(index), encoding="utf-8")
    return Catalogue(index)
