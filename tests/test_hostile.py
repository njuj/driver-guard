"""Forged drivers, damaged catalogues and hostile names: what driver-guard must survive without
running long, crashing, missing a driver or printing something it should not.

Every driver image here is built in memory by drvbuild and never loaded; the catalogue server is a
local socket."""

import contextlib
import http.server
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from driverguard import analyze, caps, cli, lol, pe, windows  # noqa: E402
from driverguard.analyze import Driver  # noqa: E402
from drvbuild import make_driver  # noqa: E402
from test_driverguard import fake_catalogue  # noqa: E402

OPEN_DEVICE = ["IoCreateDevice", "IoCreateSymbolicLink"]


def overlapping_sections(n: int, size: int, executable=True) -> bytes:
    """A driver whose section table holds n sections, all covering the same `size` bytes of the file."""
    base = make_driver(OPEN_DEVICE + ["MmMapIoSpace"])
    lfanew = struct.unpack_from("<I", base, 0x3C)[0]
    table = lfanew + 24 + struct.unpack_from("<H", base, lfanew + 20)[0]
    head = -(-(table + 40 * n) // 0x200) * 0x200
    one = struct.pack("<8sIIIIIIHHI", b".text", size, 0x1000, size, head, 0, 0, 0, 0,
                      0x60000020 if executable else 0x40000040)
    data = bytearray(base[:table] + one * n)
    data += bytes(head - len(data) + size)
    struct.pack_into("<H", data, lfanew + 6, n)
    struct.pack_into("<I", data, lfanew + 24 + 60, head)                    # SizeOfHeaders
    return bytes(data)


def import_table(descriptors: int, entries: int, then: list[str] | None = None) -> bytes:
    """An x64 image whose import directory has `descriptors` descriptors sharing one table of `entries`
    harmless imports, then (optionally) one more descriptor importing `then`."""
    rva = 0x1000
    count = descriptors + (1 if then else 0)
    hint = 20 * (count + 1)
    dll = hint + 20
    table = dll + 16
    shared = struct.pack("<Q", rva + hint) * entries + bytes(8)
    last = table + len(shared)
    names_at = last + 8 * (len(then or []) + 1)
    names, thunks = b"", b""
    for name in then or []:
        thunks += struct.pack("<Q", rva + names_at + len(names))
        names += b"\0\0" + name.encode() + b"\0\0"
    own = struct.pack("<IIIII", rva + last, 0, 0, rva + dll, rva + last) if then else b""
    idata = (struct.pack("<IIIII", rva + table, 0, 0, rva + dll, rva + table) * descriptors + own + bytes(20) +
             b"\0\0ExAllocatePool2\0".ljust(20, b"\0") + b"ntoskrnl.exe".ljust(16, b"\0") + shared +
             (thunks + bytes(8) + names if then else b""))
    idata += bytes(-len(idata) % 0x200)
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 8, rva, hint)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0, len(idata), 0, rva, rva, 0x140000000,
                      0x1000, 0x200, 10, 0, 10, 0, 10, 0, 0, rva + len(idata), 0x400, 0, 1, 0x160, 0x40000, 0x1000,
                      0x100000, 0x1000, 0, 16) + bytes(dirs)
    sec = struct.pack("<8sIIIIIIHHI", b".idata", len(idata), rva, len(idata), 0x400, 0, 0, 0, 0, 0xC0000040)
    return (dos + coff + opt + sec).ljust(0x400, b"\0") + idata


def judged_file(data: bytes, catalogue=None, sig=None, name="iotool.sys") -> Driver:
    with tempfile.TemporaryDirectory() as t:
        path = Path(t) / name
        path.write_bytes(data)
        d = Driver(str(path), service="iotool", state="Running")
        analyze.read(d, catalogue)
    d.path = r"C:\Windows\System32\drivers" + "\\" + name
    d.sig = sig
    analyze.judge(d, catalogue)
    return d


def quiet_main(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class ForgedImages(unittest.TestCase):
    def test_overlapping_sections_are_not_hashed_again(self):
        data = overlapping_sections(2000, 64 * 1024)
        with self.assertRaises(pe.PEError):
            pe.authentihash(data)

    def test_one_pass_gives_both_authenticode_hashes(self):
        data = make_driver(OPEN_DEVICE)
        both = pe.authentihashes(data)
        self.assertEqual(both, {"sha256": pe.authentihash(data), "sha1": pe.authentihash(data, "sha1")})

    def test_overlapping_code_sections_are_searched_once(self):
        data = overlapping_sections(96, 16 * 2**20)
        start = time.perf_counter()
        caps.capabilities(data)
        self.assertLess(time.perf_counter() - start, 2)          # 96 separate searches took about 10 s

    def test_imports_after_many_descriptors_are_still_read(self):
        c = caps.capabilities(import_table(64, 1, OPEN_DEVICE + ["MmMapIoSpace"]))
        self.assertTrue(c.byovd)
        self.assertTrue(c.complete)

    def test_import_table_past_the_budget_is_marked_incomplete(self):
        c = caps.capabilities(import_table(1, caps.MAX_THUNKS + 10))
        self.assertFalse(c.complete)
        d = judged_file(import_table(1, caps.MAX_THUNKS + 10))
        self.assertIn("not fully read", d.findings[0].title)

    def test_an_import_table_that_cannot_be_read_is_marked_incomplete(self):
        # before: the unread imports were dropped without a word, so a weapon could go unseen
        good = import_table(1, 1, OPEN_DEVICE + ["MmMapIoSpace"])
        self.assertTrue(caps.capabilities(good).byovd)
        dirs = 0x40 + 24 + 112
        lost_dir, lost_thunks = bytearray(good), bytearray(good)
        struct.pack_into("<I", lost_dir, dirs + 8, 0xFFFFFFF0)
        struct.pack_into("<IIIII", lost_thunks, 0x400 + 20, 0x7FFF0000, 0, 0, 0x1000, 0x7FFF0000)
        names_at = good.rindex(b"IoCreateDevice") - 2
        for name, data in (("import directory", bytes(lost_dir)), ("thunks", bytes(lost_thunks)),
                           ("cut in the names", good[:names_at + 4])):
            with self.subTest(name):
                c = caps.capabilities(data)
                self.assertFalse(c.complete)
                self.assertIn("points outside the file's data", c.gap)
                self.assertIn("not fully read", judged_file(data).findings[-1].title)

    def test_damage_in_one_import_descriptor_keeps_the_next_ones(self):
        # e5-qa review of unit 06: it stopped at the first damaged descriptor, so the weapons imported by a later
        # one were lost and a BYOVD candidate looked harmless
        good = bytearray(import_table(1, 1, OPEN_DEVICE + ["MmMapIoSpace"]))
        struct.pack_into("<I", good, 0x400, 0x7FFF0000)                 # descriptor 0: its thunks unmapped
        struct.pack_into("<I", good, 0x400 + 16, 0x7FFF0000)
        c = caps.capabilities(bytes(good))
        self.assertTrue(c.byovd)
        self.assertFalse(c.complete)
        self.assertIn("points outside the file's data", c.gap)

    def test_capabilities_carry_their_evidence(self):
        c = caps.capabilities(make_driver(OPEN_DEVICE + ["MmMapIoSpace"], b"\x0f\x22\xc0\xc3"))
        self.assertIn("imports MmMapIoSpace", c.evidence)
        self.assertIn("imports IoCreateSymbolicLink", c.evidence)
        self.assertIn("mov cr0 in code at file offset 0x400", c.evidence)


class Files(unittest.TestCase):
    def test_file_larger_than_any_driver_is_not_read(self):
        with mock.patch.object(analyze, "MAX_FILE", 100):
            d = judged_file(make_driver(OPEN_DEVICE + ["MmMapIoSpace"]))
        self.assertIsNone(d.hashes)
        self.assertIn("not read", d.findings[0].title)

    def test_file_that_grows_after_the_check_is_not_read_whole(self):
        small = os.stat_result((0o100644, 0, 0, 1, 0, 0, 10, 0, 0, 0))     # a regular 10-byte file
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "grow.sys"
            path.write_bytes(make_driver(OPEN_DEVICE))
            d = Driver(str(path))
            with mock.patch.object(analyze, "MAX_FILE", 100), mock.patch("os.stat", return_value=small), \
                    mock.patch("os.fstat", return_value=small):
                analyze.read(d, None)
        self.assertIsNone(d.hashes)
        self.assertIn("not read", d.findings[0].title)

    def test_a_file_that_cannot_be_read_is_shown(self):
        # before: an `info` finding, hidden without --all, so the report did not say the file was never checked
        real = os.open

        def refuse(path, *a, **k):
            if str(path).endswith(".sys"):
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)
        with mock.patch.object(analyze.os, "open", side_effect=refuse):
            d = judged_file(make_driver(OPEN_DEVICE))
        self.assertIsNone(d.hashes)
        f = next(f for f in d.findings if f.title == "could not read the file")
        self.assertEqual(f.severity, "low")
        self.assertIn("not hashed or checked against LOLDrivers", f.detail)

    def test_a_path_that_is_not_a_regular_file_is_shown(self):
        # e1-terminal review: it was an info finding, hidden without --all, like an unreadable file before unit 07
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t) / "folder.sys"
            folder.mkdir()
            d = Driver(str(folder))
            analyze.read(d, None)
        self.assertIsNone(d.hashes)
        f = next(f for f in d.findings if f.title == "not a regular file, not read")
        self.assertEqual(f.severity, "low")
        self.assertIn("not hashed or checked against LOLDrivers", f.detail)

    @unittest.skipUnless(sys.platform == "win32", "named pipes in the Windows device namespace")
    def test_a_device_path_is_not_even_stated(self):
        # e1-terminal review: os.stat opens the path on Windows, so naming \\.\pipe\x made driver-guard connect to
        # whoever serves that pipe. A local pipe of this test, nonblocking: ConnectNamedPipe says whether a client came
        import ctypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateNamedPipeW.restype = ctypes.c_void_p
        name = rf"\\.\pipe\driver-guard-test-{os.getpid()}"
        h = k.CreateNamedPipeW(name, 3, 1, 1, 512, 512, 0, None)    # duplex; PIPE_NOWAIT; one instance
        self.assertNotIn(h, (None, ctypes.c_void_p(-1).value), ctypes.get_last_error())
        try:
            for path in (name, name.replace("\\", "/")):
                with self.subTest(path):
                    code, out, err = quiet_main("--offline", "--no-color", "--all", path)
                    self.assertIn("not a regular file, not read", out)
                    self.assertNotIn("without a .sys extension", out)         # e1 I9: a pipe has no file name
                    k.ConnectNamedPipe(ctypes.c_void_p(h), None)
                    self.assertEqual(ctypes.get_last_error(), 536, "a client connected")   # ERROR_PIPE_LISTENING
        finally:
            k.CloseHandle(ctypes.c_void_p(h))

    @unittest.skipUnless(sys.platform == "win32", "Windows path forms")
    def test_a_drive_path_behind_a_device_prefix_is_still_read(self):
        # e1 L3 on unit 12: \\.\C:\...\x.sys and \\?\C:\... name files (windows.on_network says so too); unit 12
        # took them for devices and did not read them
        with tempfile.TemporaryDirectory() as t:
            path = Path(t, "a.sys")
            path.write_bytes(make_driver(OPEN_DEVICE))
            for prefix in ("\\\\.\\", "\\\\?\\"):
                with self.subTest(prefix):
                    self.assertFalse(analyze.device_path(prefix + str(path.resolve())))
                    d = Driver(prefix + str(path.resolve()))
                    analyze.read(d, None)
                    self.assertIsNotNone(d.hashes)
        for raw in ("\\\\.\\pipe\\x", "//./pipe/x", "\\\\.\\C:", "\\\\?\\GLOBALROOT\\x", "\\??\\pipe\\x"):
            self.assertTrue(analyze.device_path(raw), raw)

    def test_reading_a_small_driver_does_not_reserve_the_whole_limit(self):
        # before: f.read(MAX_FILE + 1) made Python allocate 512 MB for every driver, whatever its size
        import tracemalloc
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "small.sys"
            path.write_bytes(make_driver(OPEN_DEVICE))
            tracemalloc.start()
            try:
                analyze.read(Driver(str(path)), None)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertLess(peak, 16 * 2**20)

    def test_a_file_that_is_not_a_valid_image_says_so(self):
        # before: no Authenticode hash and no word about it (or a hash over bytes the file does not have)
        good = make_driver(OPEN_DEVICE)
        lfanew = struct.unpack_from("<I", good, 0x3C)[0]
        opt = lfanew + 24
        sec = opt + struct.unpack_from("<H", good, lfanew + 20)[0]
        headers_past_end = bytearray(good)
        struct.pack_into("<I", headers_past_end, opt + 60, len(good) + 0x1000)
        section_past_end = bytearray(good)
        struct.pack_into("<I", section_past_end, sec + 16, len(good))
        for name, data, why in (("text", b"hello" * 100, "not a PE file"), ("cut", good[:0x100], "the headers run past the end of the file"),
                                ("headers", bytes(headers_past_end), "the headers run past the end of the file"),
                                ("section", bytes(section_past_end), "section 1 runs past the end of the file")):
            with self.subTest(name):
                d = judged_file(data)
                self.assertIsNone(d.auth)
                self.assertIsNotNone(d.hashes)                          # the file hashes are still matched
                self.assertIn(f"not a valid driver image: {why}", [f.title for f in d.findings])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_is_not_opened(self):
        with tempfile.TemporaryDirectory() as t:
            fifo = Path(t) / "pipe"
            os.mkfifo(fifo)
            drivers = analyze.scan_files([t])
            done = threading.Thread(target=analyze.run, args=(drivers, None, None), daemon=True)
            done.start()
            done.join(5)
            self.assertFalse(done.is_alive(), "blocked opening a FIFO")
            self.assertIn("not a regular file", drivers[0].findings[0].title)


class Signatures(unittest.TestCase):
    def test_microsoft_name_on_an_untrusted_certificate_hides_nothing(self):
        data = make_driver(OPEN_DEVICE + ["MmMapIoSpace"])
        for status in ("UnknownError", "NotTrusted", "HashMismatch"):
            d = judged_file(data, sig={"status": status, "signer": "CN=Microsoft Windows, O=Microsoft Corporation"})
            self.assertTrue(any(f.title.startswith("BYOVD candidate") for f in d.findings), status)
        own = judged_file(data, sig={"status": "Valid", "signer": "CN=Microsoft Windows, O=Microsoft Corporation"})
        self.assertEqual(own.findings, [])


class Catalogues(unittest.TestCase):
    def test_damaged_entries_are_skipped_not_fatal(self):
        cat = fake_catalogue(md5="b" * 32) + [
            {"Id": "num-tag", "Tags": [1, None, "fine.sys"], "Commands": "text",
             "KnownVulnerableSamples": [{"SHA256": 5, "MD5": ["x"]}, "sample", {"Authentihash": ["y"]}]},
            {"Tags": ["no-id.sys"]}, "not an entry", {"Id": 7}]
        c = lol.Catalogue(lol.build_index(cat))
        self.assertEqual(sorted(c.entries), ["aaaa-mal", "bbbb-vuln", "num-tag"])
        self.assertEqual(c.by_hash({"md5": "b" * 32, "sha1": "", "sha256": ""}, None)[0].id, "bbbb-vuln")
        self.assertEqual(c.by_name("fine.sys").id, "num-tag")

    def test_text_that_is_not_a_catalogue_is_an_error_message(self):
        with tempfile.TemporaryDirectory() as t:
            sample = Path(t) / "a.sys"
            sample.write_bytes(b"x")
            for content in ({"a": 1}, [], [{"Tags": ["a.sys"]}], "text"):
                db = Path(t) / "drivers.json"
                db.write_text(json.dumps(content))
                code, out, err = quiet_main(str(sample), "--db", str(db), "--json")
                self.assertIn("could not get the LOLDrivers catalogue", err, content)
                self.assertIsNone(json.loads(out)["catalogue"])

    def test_wrong_shaped_cached_index_is_not_used(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(lol, "cache_dir", lambda: Path(t)):
            for index in ({"entries": {"x": {"category": "m", "bogus": 1}}, "hashes": {}, "names": {}},
                          {"entries": {}, "hashes": {}, "names": {}}, ["list"], {"entries": "x"}):
                (Path(t) / "loldrivers-index.json").write_text(json.dumps(index))
                self.assertIsNone(lol.load(offline=True), index)

    def test_wrong_typed_index_values_are_no_match(self):
        index = lol.build_index(fake_catalogue())
        index["hashes"]["f" * 64] = ["bbbb-vuln"]
        index["names"]["x.sys"] = {"id": 1}
        c = lol.Catalogue(index)
        self.assertIsNone(c.by_hash({"md5": "", "sha1": "", "sha256": "f" * 64}, None))
        self.assertIsNone(c.by_name("x.sys"))

    def test_failed_update_keeps_the_cached_catalogue(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(lol, "cache_dir", lambda: Path(t)), \
                mock.patch.object(lol, "download", side_effect=OSError("network down")):
            (Path(t) / "loldrivers-index.json").write_text(json.dumps(lol.build_index(fake_catalogue())))
            notes = []
            self.assertEqual(len(lol.load(update=True, log=notes.append)), 2)
            self.assertIn("using the cached one", notes[-1])

    def test_oversized_download_is_refused(self):
        body = json.dumps(fake_catalogue()).encode()

        class Server(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(lol, "URL", f"http://127.0.0.1:{srv.server_address[1]}/drivers.json"):
                self.assertEqual(len(lol.download()), 2)
                with mock.patch.object(lol, "MAX_DOWNLOAD", len(body) - 1), self.assertRaises(ValueError):
                    lol.download()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sample_listed_by_sha1_authenticode_hash_only(self):
        data = make_driver(OPEN_DEVICE + ["ZwTerminateProcess"])
        cat = lol.Catalogue(lol.build_index([{"Id": "x", "Category": "vulnerable driver", "Tags": ["k.sys"],
                                              "KnownVulnerableSamples": [
                                                  {"Authentihash": {"SHA1": pe.authentihash(data, "sha1")}}]}]))
        d = judged_file(data, cat, name="k.sys")
        self.assertIn("Authenticode-hash match", d.match[1])


class Evidence(unittest.TestCase):
    def test_how_sure_each_finding_is(self):
        data = make_driver(OPEN_DEVICE + ["MmMapIoSpace"])
        md5 = lol.Catalogue(lol.build_index(fake_catalogue(md5=pe.file_hashes(data)["md5"])))
        hit = judged_file(data, md5, name="oldtool.sys").findings[0]
        self.assertEqual(hit.confidence, "confirmed")
        self.assertEqual(hit.evidence, ["MD5 match with LOLDrivers bbbb-vuln"])
        sha = lol.Catalogue(lol.build_index(fake_catalogue(mal=pe.file_hashes(data)["sha256"])))
        self.assertEqual(judged_file(data, sha).findings[0].confidence, "confirmed")
        shape = judged_file(data, lol.Catalogue(lol.build_index(fake_catalogue())), name="oldtool.sys").findings[0]
        self.assertEqual(shape.confidence, "suspicious")
        self.assertIn("imports MmMapIoSpace", shape.evidence)
        self.assertIn("file name listed in LOLDrivers bbbb-vuln", shape.evidence)
        name_only = judged_file(make_driver(["IoCreateDevice"]), lol.Catalogue(lol.build_index(fake_catalogue())),
                                name="oldtool.sys").findings[0]
        self.assertEqual((name_only.severity, name_only.confidence), ("low", "weak"))

    def test_json_reports_schema_catalogue_and_evidence(self):
        data = make_driver(OPEN_DEVICE + ["MmMapIoSpace"])
        with tempfile.TemporaryDirectory() as t:
            sample = Path(t) / "iotool.sys"
            sample.write_bytes(data)
            db = Path(t) / "drivers.json"
            db.write_text(json.dumps(fake_catalogue()))
            report = json.loads(quiet_main(str(sample), "--db", str(db), "--json")[1])
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["catalogue"]["entries"], 2)
        drv = report["drivers"][0]
        self.assertEqual(drv["authentihash_sha1"], pe.authentihash(data, "sha1"))
        self.assertTrue(drv["capabilities"]["complete"])
        self.assertIn("imports MmMapIoSpace", drv["capabilities"]["evidence"])
        self.assertTrue(all("confidence" in f and "evidence" in f for f in drv["findings"]))


class Output(unittest.TestCase):
    def test_an_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error, and a file name can start with "-"
        bad = "--x\x1b]0;pwn\x07\u202e"
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            cli.main(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: --x\\x1b]0;pwn\\x07\\u202e", err.getvalue())
        for raw in "\x1b\x07\u202e":
            self.assertNotIn(raw, err.getvalue())

    def test_exit_codes_as_the_readme_says(self):
        with tempfile.TemporaryDirectory() as t:
            code, out, err = quiet_main("--offline", "--db", str(Path(t) / "none.json"), str(Path(t) / "nope.sys"))
            self.assertEqual((code, out), (2, ""))                  # a named path that does not exist: nothing checked
            self.assertIn("not found", err)
            code, out, _ = quiet_main("--offline", "--json", t)       # a folder with no drivers
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["drivers"], [])

    def test_names_cannot_drive_the_terminal(self):
        d = Driver("C:\\drv\\a\x1b]0;title\x07\u202egnp.sys", service="svc\x1b[8m", state="Running", exists=True,
                   sig={"status": "Valid", "signer": "CN=Vendor\x1b[2J", "company": "Acme\nHIGH     fake.sys",
                        "product": "\u200bP"})
        d.findings.append(analyze.Finding("low", "known vulnerable driver: \x1b[31mkill", "see\u2028here"))
        out = cli.render([d], {}, [], None, True, 4, color=False)
        self.assertFalse([ch for ch in out if ch != "\n" and (ord(ch) < 32 or 0x7F <= ord(ch) < 0xA0)])
        for mark in "\u202e\u200b\u2028":
            self.assertNotIn(mark, out)
        self.assertIn("\\x1b]0;title\\x07\\u202egnp.sys", out)
        self.assertNotIn("\nHIGH     fake.sys", out)

    def test_an_unexpected_error_exits_2_with_an_escaped_traceback(self):
        # before, a bug raised out of main: exit 1 (which means findings) and a raw traceback
        with tempfile.TemporaryDirectory() as t, mock.patch.object(analyze, "scan_files", side_effect=RuntimeError("bug \x1b]0;owned\x07 \u202e")):
            p = Path(t) / "x.sys"
            p.write_bytes(b"MZ")
            code, _, err = quiet_main(str(p), "--offline", "--db", str(Path(t) / "none.json"))
        self.assertEqual(code, 2)                         # the error code, not 1 (findings)
        self.assertIn("RuntimeError: bug \\x1b]0;owned\\x07 \\u202e", err)
        self.assertNotIn("\x1b", err)

    def test_unassigned_and_surrogate_code_points_are_escaped(self):
        # U+0378 and U+2065 are unassigned (Cn) in Unicode 15-17 (Python 3.12-3.15): a newer Unicode may make them
        # format characters; a lone surrogate would print as "?"; U+E000 is private use (Co) and stays
        self.assertEqual(cli._clean("a\u0378b\u2065c\ud800d\ue000e"), "a\\u0378b\\u2065c\\ud800d\ue000e")
        d = Driver("C:\\drv\\x\u2065\ud800.sys", service="s", state="Running", exists=True, sig={"status": "Valid"})
        d.findings.append(analyze.Finding("low", "t", "d"))
        out = cli.render([d], {}, [], None, True, 4, color=False)
        self.assertIn("x\\u2065\\ud800.sys", out)

    def test_catalogue_errors_cannot_drive_the_terminal(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(lol, "cache_dir", lambda: Path(t)), \
                mock.patch.object(lol, "download", side_effect=OSError("HTTP Error 502: \x1b]0;owned\x07")):
            err = quiet_main(t, "--update")[2]
        self.assertNotIn("\x1b", err)
        self.assertIn("\\x1b]0;owned", err)

    def test_no_catalogue_is_not_reported_clean(self):
        d = Driver(r"C:\Windows\System32\drivers\x.sys", exists=True)
        out = cli.render([d], {}, [], None, True, 3, color=False)
        self.assertNotIn("no known vulnerable", out)
        self.assertIn("not checked against LOLDrivers", out)



class NetworkPaths(unittest.TestCase):
    """A service whose file is on a share: opening it would log this account in to that host over SMB. srv.invalid
    never resolves, and every file call is recorded, so nothing here reaches a network."""
    SHARE = r"\\srv.invalid\share\evil.sys"

    def recorder(self):
        calls = []
        real = {"stat": os.stat, "open": os.open, "exists": os.path.exists}

        def wrap(name):
            def call(path, *a, **k):
                calls.append(str(path))
                if "srv.invalid" in str(path):
                    if name == "exists":
                        return False
                    raise OSError(53, "the network path was not found (recorded, not sent)")
                return real[name](path, *a, **k)
            return call
        patches = [mock.patch("os.stat", wrap("stat")), mock.patch("os.open", wrap("open")),
                   mock.patch("os.path.exists", wrap("exists"))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return calls

    def test_service_path_forms_that_name_a_share(self):
        self.assertEqual(windows.normalize(r"\??\UNC\srv.invalid\share\a.sys"), r"\\srv.invalid\share\a.sys")
        for p in (self.SHARE, r"\\?\UNC\srv.invalid\share\a.sys", "//srv.invalid/share/a.sys",
                  r"\\?\GLOBALROOT\Device\Mup\srv.invalid\a.sys"):
            self.assertTrue(windows.on_network(p), p)
        for p in (r"\\?\C:\Windows\System32\drivers\a.sys", r"\\.\C:\a.sys", "System32\\drivers\\a.sys"):
            self.assertFalse(windows.on_network(p), p)
        with mock.patch.object(windows, "_drive_type", return_value=4):
            self.assertTrue(windows.on_network(r"Z:\drivers\a.sys"))
        with mock.patch.object(windows, "_drive_type", return_value=3):
            self.assertFalse(windows.on_network(r"C:\Windows\System32\drivers\a.sys"))

    def test_a_share_is_reported_and_never_opened(self):
        d = Driver(self.SHARE, service="evil", state="Running", remote=True)
        calls = self.recorder()
        analyze.run([d], None, {})
        self.assertEqual([c for c in calls if "srv.invalid" in c], [])
        self.assertEqual([(f.severity, f.title) for f in d.findings],
                         [("medium", "driver file on a network share or device path: not opened")])
        self.assertFalse(d.exists)

    def test_driver_services_wmi_does_not_list_come_from_the_registry(self):
        # on one Windows 11 machine WMI listed 446 of 450 driver services to a standard user: two whose access list
        # refused that user, and two more; they are taken from the registry, with their state unknown
        entries = [("Known", {"Type": 1, "ImagePath": r"\SystemRoot\System32\drivers\known.sys"}),
                   ("Hidden", {"Type": 1, "Start": 4, "ImagePath": r"\??\C:\Games\AC\hidden.sys", "DisplayName": "H"}),
                   ("NoImage", {"Type": 2, "Start": 3}),
                   ("AppSvc", {"Type": 16, "ImagePath": r"C:\x\svc.exe"}), ("NoType", {}),
                   ("Rel", {"Type": 1, "Start": 3, "ImagePath": r"drivers\rel.sys"}),             # e5-qa review L1
                   ("Share", {"Type": 1, "Start": 3, "ImagePath": r"\??\UNC\srv.invalid\s\x.sys"})]
        got = windows.registry_drivers({"known"}, entries)
        self.assertEqual([(s.name, s.state, s.start, s.path) for s in got],
                         [("Hidden", "Unknown", "Disabled", r"C:\Games\AC\hidden.sys"),
                          ("NoImage", "Unknown", "Manual", windows.SYSROOT + r"\System32\drivers\NoImage.sys"),
                          ("Rel", "Unknown", "Manual", windows.SYSROOT + r"\drivers\rel.sys"),
                          ("Share", "Unknown", "Manual", r"\\srv.invalid\s\x.sys")])
        svc = windows.Service("Known", "Known", "Running", "System", r"C:\k.sys", r"C:\k.sys")
        with tempfile.TemporaryDirectory() as t, \
                mock.patch.object(windows, "services", return_value=[svc]), \
                mock.patch.object(windows, "_registry_services", return_value=iter(entries)), \
                mock.patch.object(windows, "_drive_type", return_value=3), \
                mock.patch.object(windows, "loaded_modules", return_value=None), \
                mock.patch.object(windows, "hardening", return_value={}), \
                mock.patch.object(windows, "signatures", return_value={}), \
                mock.patch.object(sys, "platform", "win32"):
            db = Path(t) / "drivers.json"
            db.write_text(json.dumps(fake_catalogue(md5="0" * 32)))
            calls = self.recorder()
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["--db", str(db), "--json"])
        listed = {d["service"]: d["state"] for d in json.loads(out.getvalue())["drivers"]}
        self.assertEqual(listed, {"Known": "Running", "Hidden": "Unknown", "NoImage": "Unknown", "Rel": "Unknown",
                                  "Share": "Unknown"})
        self.assertEqual([c for c in calls if "srv.invalid" in c], [])      # the registry's share is never opened

    def test_live_scan_never_touches_the_share(self):
        sent = []
        svc = windows.Service("evil", "Evil", "Running", "System", self.SHARE, self.SHARE)
        with tempfile.TemporaryDirectory() as t, \
                mock.patch.object(windows, "services", return_value=[svc]), \
                mock.patch.object(windows, "_registry_services", return_value=iter(())), \
                mock.patch.object(windows, "loaded_modules", return_value=None), \
                mock.patch.object(windows, "hardening", return_value={}), \
                mock.patch.object(windows, "signatures", side_effect=lambda paths: sent.extend(paths) or {}), \
                mock.patch.object(sys, "platform", "win32"):
            db = Path(t) / "drivers.json"
            db.write_text(json.dumps(fake_catalogue(md5="0" * 32)))
            calls = self.recorder()
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["--db", str(db), "--json"])
        self.assertEqual(([c for c in calls if "srv.invalid" in c], sent), ([], []))
        drv = json.loads(out.getvalue())["drivers"][0]
        self.assertEqual((drv["exists"], drv["hashes"]), (False, None))
        self.assertIn("network share", drv["findings"][0]["title"])


class DamagedImagesProperty(unittest.TestCase):
    """Seeded random damage to a driver image: the Authenticode hash either comes out or fails with PEError, and
    what Authenticode leaves out (checksum, certificate entry and table) never changes it."""

    def test_damage_gives_a_hash_or_pe_error_never_a_crash(self):
        import random
        rnd = random.Random(11)
        good = make_driver(OPEN_DEVICE + ["MmMapIoSpace"], code=b"\x90" * 50 + b"\xc3")
        for _ in range(1500):
            data = bytearray(good[:rnd.randrange(len(good))] if rnd.random() < .3 else good)
            for _ in range(rnd.randrange(1, 16)):
                if data:
                    where = rnd.randrange(min(len(data), 0x400)) if rnd.random() < .7 else rnd.randrange(len(data))
                    data[where] = rnd.randrange(256)
            try:
                pe.authentihashes(bytes(data))
            except pe.PEError:
                pass
            caps.capabilities(bytes(data))

    def test_signing_again_keeps_the_authentihash(self):
        import random
        rnd = random.Random(12)
        good = make_driver(OPEN_DEVICE)
        base = pe.authentihashes(good)
        opt = struct.unpack_from("<I", good, 0x3C)[0] + 24
        for _ in range(50):
            cert = rnd.randbytes(rnd.randrange(8, 2000))
            data = bytearray(good + cert)
            struct.pack_into("<II", data, opt + 112 + 32, len(good), len(cert))
            struct.pack_into("<I", data, opt + 64, rnd.getrandbits(32))
            self.assertEqual(pe.authentihashes(bytes(data)), base)
            data[0x400 + rnd.randrange(0x200)] ^= 0xFF                        # one byte of code
            self.assertNotEqual(pe.authentihash(bytes(data)), base["sha256"])

if __name__ == "__main__":
    unittest.main()
