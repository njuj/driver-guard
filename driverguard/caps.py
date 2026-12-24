"""What a driver can do, read from its import table and its code: the kernel primitives that make a
driver usable as a weapon, whether or not any catalogue lists it yet.

A vulnerable driver is dangerous when two things meet: it exposes a device that ordinary programs
can open, and behind that device sits a primitive an attacker wants (map physical memory, kill a
process, copy another process's memory, write CPU registers). Real BYOVD drivers (RTCore64,
gdrv, the "Terminator" AV killers) all have both; most drivers have neither."""

from __future__ import annotations

import re
import struct

# import name -> (capability id, plain words)
IMPORTS = {
    "MmMapIoSpace": ("physmem", "map physical memory"),
    "MmMapIoSpaceEx": ("physmem", "map physical memory"),
    "MmCopyMemory": ("physmem", "map physical memory"),
    "MmGetPhysicalAddress": ("physmem", "map physical memory"),
    "ZwTerminateProcess": ("kill", "kill any process"),
    "NtTerminateProcess": ("kill", "kill any process"),
    "MmCopyVirtualMemory": ("vmem", "read and write other processes' memory"),
    "KeStackAttachProcess": ("vmem", "read and write other processes' memory"),
    "ZwWriteVirtualMemory": ("vmem", "read and write other processes' memory"),
    "READ_PORT_UCHAR": ("ports", "talk to hardware ports"),
    "WRITE_PORT_UCHAR": ("ports", "talk to hardware ports"),
    "WRITE_PORT_ULONG": ("ports", "talk to hardware ports"),
    "HalSetBusDataByOffset": ("ports", "talk to hardware ports"),
}
DEVICE = {"IoCreateSymbolicLink", "WdfDeviceCreateSymbolicLink"}       # reachable from user mode by a name
SECURE = {"IoCreateDeviceSecure", "WdmlibIoCreateDeviceSecure"}         # with an access list (SDDL)
PNP = {"IoRegisterDeviceInterface", "IoAttachDeviceToDeviceStack", "IoAttachDeviceToDeviceStackSafe",
       "PcInitializeAdapterDriver", "StorPortInitialize", "NdisMRegisterMiniportDriver"}
PHYS_DEVICE = "\\Device\\PhysicalMemory".encode("utf-16-le")
MOV_CR0 = re.compile(rb"\x0f\x22[\xc0-\xc7]")
MAX_THUNKS = 16384                  # import descriptors and entries read; Windows' tcpip.sys has 818 imports
WEAPONS = {"physmem", "kill", "vmem", "cr"}     # what BYOVD tools use; a wrmsr byte pair alone is too common to count
WORDS = {"msr": "write CPU model-specific registers", "cr": "switch off kernel write protection (CR0)",
         "physmem": "map physical memory", "kill": "kill any process",
         "vmem": "read and write other processes' memory", "ports": "talk to hardware ports"}


class Caps:
    def __init__(self, imports: set[str], found: dict[str, str], device: bool, secure: bool,
                 evidence: list[str] | None = None, gap: str = ""):
        self.imports = imports
        self.found = found                        # capability id -> plain words
        self.device = device                      # a symbolic link: any program can open it by name
        self.secure = secure                      # the device was created with an access list
        self.evidence = evidence or []            # the imports and code that gave each capability
        self.gap = gap                            # why the import table was not fully read, "" if it was
        self.complete = not gap

    @property
    def weapons(self) -> list[str]:
        return [w for w in WORDS if w in self.found and w in WEAPONS]

    @property
    def pnp(self) -> bool:
        """A hardware (Plug and Play) driver: user mode reaches it through a device interface whose access
        the device class controls, not through a name anyone can open. GPU and audio drivers map physical
        memory for good reasons; the BYOVD drivers measured (RTCore64, AsIO3, MsIo64, NTIOLib...) are all
        small legacy drivers that are not."""
        return bool(self.imports & PNP)

    @property
    def byovd(self) -> bool:
        return self.device and not self.secure and not self.pnp and bool(self.weapons)

    def describe(self) -> str:
        return ", ".join(WORDS[k] for k in WORDS if k in self.found)


def _sections(data: bytes, lfanew: int):
    nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, lfanew + 20)[0]
    sec = lfanew + 24 + opt_size
    out = []
    for i in range(min(nsec, 96)):
        name, vsize, rva, rawsize, raw = struct.unpack_from("<8sIIII", data, sec + 40 * i)
        chars = struct.unpack_from("<I", data, sec + 40 * i + 36)[0]
        out.append((rva, max(vsize, rawsize), raw, rawsize, chars))
    return out


def _imports(data: bytes, lfanew: int, sections) -> tuple[set[str], str]:
    """The imported names, and why the table was not fully read ("" when it was)."""
    opt = lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (96 if magic == 0x10B else 112)
    imp_rva = struct.unpack_from("<I", data, dirs + 8)[0]
    wide = magic == 0x20B

    def off(rva: int) -> int | None:
        for srva, size, raw, rawsize, _ in sections:
            if srva <= rva < srva + size and rva - srva < rawsize:
                return raw + rva - srva if raw + rva - srva < len(data) else None    # a cut file
        return None

    def cstr(o: int) -> str:
        end = data.find(b"\0", o, o + 256)
        return data[o:end if end != -1 else o + 256].decode("latin-1")

    names: set[str] = set()
    budget = MAX_THUNKS
    unreadable = "the import table points outside the file's data: what it can do was not fully read"
    gap = ""                                        # a damaged descriptor: noted, the next ones are still read
    if not imp_rva:
        return names, ""
    d = off(imp_rva)
    while True:
        if d is None or d + 20 > len(data):
            return names, unreadable
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, d)
        if not (oft or name_rva or ft):
            return names, gap
        d += 20
        if not budget:
            return names, f"import table past {MAX_THUNKS} entries: what it can do was not fully read"
        budget -= 1
        t = off(oft or ft)
        while True:
            if t is None or t + (8 if wide else 4) > len(data):
                gap = unreadable
                break
            v = struct.unpack_from("<Q" if wide else "<I", data, t)[0]
            if not v:
                break
            if not budget:
                return names, f"import table past {MAX_THUNKS} entries: what it can do was not fully read"
            budget -= 1
            if not v >> (63 if wide else 31):                     # by name, not by ordinal
                h = off(v & 0x7FFFFFFF)
                if h is None:
                    gap = unreadable
                else:
                    names.add(cstr(h + 2))
            t += 8 if wide else 4


def _code_patterns(data: bytes, sections) -> tuple[dict[str, str], list[str]]:
    found, evidence, ranges = {}, [], []
    for _, _, raw, rawsize, chars in sorted(sections, key=lambda s: s[2]):
        if not chars & 0x20000000:                                # IMAGE_SCN_MEM_EXECUTE
            continue
        end = min(raw + rawsize, len(data))
        if ranges and raw < ranges[-1][1]:                        # overlapping sections are searched once
            ranges[-1][1] = max(ranges[-1][1], end)
        elif raw < end:
            ranges.append([raw, end])
    for start, end in ranges:
        if "msr" not in found and (at := data.find(b"\x0f\x30", start, end)) != -1:      # wrmsr
            found["msr"] = WORDS["msr"]
            evidence.append(f"wrmsr in code at file offset {at:#x}")
        if "cr" not in found and (m := MOV_CR0.search(data, start, end)):              # mov cr0, reg
            found["cr"] = WORDS["cr"]
            evidence.append(f"mov cr0 in code at file offset {m.start():#x}")
    return found, evidence


def capabilities(data: bytes) -> Caps | None:
    """None when the file is not a PE this parser can read; never raises on a damaged file."""
    try:
        if data[:2] != b"MZ":
            return None
        lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[lfanew:lfanew + 4] != b"PE\0\0":
            return None
        sections = _sections(data, lfanew)
        imports, gap = _imports(data, lfanew, sections)
        found, evidence = _code_patterns(data, sections)
    except (struct.error, IndexError):
        return None
    for name in sorted(imports):
        if name in IMPORTS:
            cid, words = IMPORTS[name]
            found.setdefault(cid, words)
        if name in IMPORTS or name in DEVICE or name in SECURE or name in PNP:
            evidence.append(f"imports {name}")
    if PHYS_DEVICE in data and "ZwOpenSection" in imports:
        found.setdefault("physmem", WORDS["physmem"])
        evidence.append("opens \\Device\\PhysicalMemory (ZwOpenSection)")
    return Caps(imports, found, bool(imports & DEVICE), bool(imports & SECURE), evidence, gap)
