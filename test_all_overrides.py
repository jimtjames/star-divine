#!/usr/bin/env python3
"""Offline tests for all_overrides.py. No camera, no USB, no pyusb and no Sony firmware needed.

usage: python3 -B test_all_overrides.py [SECTION ...]

Every camera reply is SYNTHETIC (sim_camera.py), and so is the memory: random bytes stand in for the 21 firmware blocks, with hashes to match.
So these tests cover the tool's own logic. They cannot show that the hashes in IDENTITY_SHA256 are those of firmware 3.10, or what an override does to a photo.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import itertools
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import all_overrides as R  # noqa: E402

import sim_camera  # noqa: E402
from sim_camera import SimStorage, SimUsb  # noqa: E402

ALL = tuple(R.BY_KEY)


def synthetic_image() -> bytes:
    image = bytearray(R.AVCAM_END - R.AVCAM_START)
    for name, (pa, size) in R.IDENTITY.items():
        image[pa - R.AVCAM_START:pa - R.AVCAM_START + size] = hashlib.shake_256(name.encode()).digest(size)
    return bytes(image)


IMAGE, KEYS = synthetic_image(), R.load_keys()
SHIPPED = dict(R.IDENTITY_SHA256)
R.IDENTITY_SHA256.update({n: R.sha(IMAGE[pa - R.AVCAM_START:][:size]) for n, (pa, size) in R.IDENTITY.items()})  # in place: exchange() uses this dict
SRC, COPY, WINDOW, DESC, REC = (R.STATE[n][0] for n in ("opt_src", "opt_copy", "pga_window", "descriptor", "record"))
ON_WIRE = [(0x046435F5, 1, b"\x10"), (0x0466167B, 1, b"\1"), (0x0466167D, 1, b"\1"), (0x0466167A, 1, b"\1"), (0x0435778C, 1, b"\0")]
BACK = [(pa, 1, b"\x14" if pa == 0x0435778C else b"\0") for pa, _n, _v in reversed(ON_WIRE)]
count = 0


class SimCamera(sim_camera.SimCamera):
    """The shared simulator, started with the memory the mxcm guards expect, plus stray changes next to the mxcm byte."""

    def __init__(self, image: bytes, keys: list[bytes], *, pokes: dict[int, bytes] | None = None, **kw: Any) -> None:
        super().__init__(image, keys, pokes=R.simulated_memory(), **kw)
        for pa, data in (pokes or {}).items():
            self.poke(pa, data)
        self.start = bytes(self.mem)

    def write(self, data: bytes) -> None:
        nth, hit = len(self.writes) + 1, self.authed and len(data) > R.HDR_SIZE + 8 and data[R.HDR_SIZE:][:4] == struct.pack("<I", DESC)
        stray = hit and f"neighbor_{nth}" in self.faults
        self.faults -= {f"neighbor_{nth}"} if stray else set()
        super().write(data)
        if stray:
            self.poke(DESC + 5, b"\1")
        if len(self.writes) == nth and f"record_{nth}" in self.faults:
            self.poke(REC + 0x90, b"\2")


def ok(text: str) -> None:
    global count
    count += 1
    print(f"  PASS {text}")


def refuses(fn: Any, kind: type = R.Refused) -> bool:
    try:
        fn()
    except kind:
        return True
    return False


def run(action: str, names: tuple[str, ...] = ALL, *, camera: SimCamera | None = None, session: R.Session | None = None, **kw: Any) -> tuple[SimCamera, R.Session, str]:
    """-> (camera, session, printed text)"""
    camera, session = camera or SimCamera(IMAGE, KEYS, **kw), session or R.Session("selftest", action, names)
    with contextlib.redirect_stdout(io.StringIO()) as out:
        with contextlib.suppress(KeyboardInterrupt):
            R.exchange(camera, session, action, names, KEYS)
        session.finish(*session.outcome)
    assert camera.controls == ["START_SENSER", "STOP_SENSER"], camera.controls
    return camera, session, out.getvalue()


def off(*names: str, copied: bool = True) -> dict[int, bytes]:
    pokes = {R.BY_KEY[n].pa: bytes([R.BY_KEY[n].off]) for n in names}
    if copied:
        pokes |= {COPY + R.BY_KEY[n].index: b"\1" for n in names if R.BY_KEY[n].block == "opt_src"}
    return pokes


def changed(a: bytes, b: bytes) -> list[int]:
    return [R.AVCAM_START + j for i in range(0, len(a), 4096) if a[i:i + 4096] != b[i:i + 4096] for j in range(i, min(i + 4096, len(a))) if a[j] != b[j]]


def test_login() -> None:
    print("[1] Login code with every possible salt")
    wrapped = 0
    for code in (2, 4, 6, 8):
        for salt in range(0x10000):
            raw = ~(code + salt) & 0xFFFF
            assert R.login_code(raw, salt) == code
            old = (~raw & 0xFFFF) - salt
            assert old == code or (old == code - 0x10000 and code + salt > 0xFFFF)
            wrapped += old != code
    assert -65530 & 0xFFFF == 6
    ok(f"all 65536 salts x 4 codes decode correctly; the old formula is wrong for {wrapped} of them, always by exactly 65536")
    for salt in (0, 1, 0x7FFF, 0xFFF7, 0xFFF8, 0xFFFA, 0xFFFB, 0xFFFC, 0xFFFF):
        cam, ses, _ = run("probe", salts=(salt,))
        assert ses.man["status"] == "complete", (salt, ses.man["error"])
    assert any(e.get("wrapped") for e in ses.events)
    ok("complete login with fixed salts around the wrap, 0xFFFF included")
    for fault, text in (("login_refused", "result byte 0"), ("login_code_7", "final code 7"), ("verify_fails", "verify code 5"), ("legacy_login", "challenge code 2")):
        for salt in (0x1234, 0xFFFF):
            cam, ses, _ = run("set", faults=(fault,), salts=(salt,))
            assert ses.man["status"] == "stopped" and text in ses.man["error"] and not cam.requests, (fault, ses.man)
    ok("real login failures still stop the run, wrapped or not, before any memory access")


def test_guards() -> None:
    print("[2] Nothing but the ten known one-byte writes can be sent")
    assert R.WRITES == {(0x046435F5, 0), (0x046435F5, 0x10), (0x0466167A, 0), (0x0466167A, 1), (0x0466167B, 0), (0x0466167B, 1), (0x0466167D, 0), (0x0466167D, 1), (0x0435778C, 0), (0x0435778C, 0x14)}
    P, n = struct.pack, 0
    for o in R.ORDER:
        for old, new in ((o.stock, o.off), (o.off, o.stock)):
            step = R.Step(o, old, new)
            assert R.check_write(P("<IIB", o.pa, 1, new), step)
            for pa in {*range(SRC - 2, SRC + 10), *range(COPY, COPY + 8), *range(WINDOW, WINDOW + 8), *range(DESC - 4, DESC + 34), *range(REC, REC + 0x100, 0x10), 0x035C6000, 0x0433C600}:
                for v in range(256):
                    if (pa, v) != (o.pa, new):
                        assert refuses(lambda: R.check_write(P("<IIB", pa, 1, v), step))
                        n += 1
            for body in (P("<IIB", o.pa, 0, new), P("<IIB", o.pa, 2, new), P("<II", o.pa, 1), P("<IIB", o.pa, 1, new) + b"\0", b""):
                assert refuses(lambda: R.check_write(body, step))
        for old, new in ((o.stock, o.stock), (o.off, o.off), (7, o.off), (7, o.stock)):
            assert refuses(lambda: R.check_write(P("<IIB", o.pa, 1, new), R.Step(o, old, new)))
    ok(f"{n} other address/value pairs, and wrong sizes and no-change writes, refused")
    cam = SimCamera(IMAGE, KEYS)
    link = R.Link(cam, R.Session("selftest", "probe", ALL))
    assert refuses(lambda: link.write(R.Step(R.ORDER[0], 0, 0x10), {})) and refuses(lambda: link.read("anything")) and refuses(lambda: link.control((2, 0, 0)))
    assert refuses(lambda: link.login_packet(7)) and not cam.controls and not cam.queue and not cam.requests
    ok("a probe cannot write; unknown reads, control requests and login commands are refused unsent")


def test_actions() -> None:
    print("[3] Probe, set and restore")
    cam, ses, text = run("probe")
    assert ses.man["status"] == "complete" and ses.man["all_stock_before"] and not cam.writes and cam.mem == cam.start and "Every setting read is stock" in text and not ses.man["notes"]
    reads = [struct.unpack("<II", b) for f, b in cam.requests if f == R.FN_MEMORY]
    assert sorted(reads) == sorted(R.READS.values())
    ok("probe reads exactly the fixed list, once, and writes nothing")
    for jobs in (False, True):
        cam, ses, text = run("set")
        assert ses.man["status"] == "complete" and cam.writes == ON_WIRE and changed(cam.start, cam.mem) == sorted(w[0] for w in ON_WIRE)
        assert all(s["write"] == "accepted" and s["read_back"] == "verified" for s in ses.steps)
        assert "now: pga OFF, lim28 OFF, shd OFF, lga OFF, mxcm OFF" in text and "take flats" in text and "Let live view run" in text
        if jobs:
            cam.job()
        back, ses, _ = run("restore", camera=reborn(cam))
        if jobs:
            back.job()
        assert ses.man["status"] == "complete" and back.writes == BACK and back.mem == cam.start
    ok("set turns all five off in one login (pga, lim28, shd, lga, mxcm); restore reverses it and returns the whole memory image")
    n = 0
    for k in range(6):
        for already in itertools.combinations(ALL, k):
            for m in range(1, 6):
                for names in itertools.combinations(ALL, m):
                    for action in ("set", "restore"):
                        cam, ses, _ = run(action, names, pokes=off(*already))
                        todo = [x for x in names if (x in already) != (action == "set")]
                        after = set(already) | set(names) if action == "set" else set(already) - set(names)
                        seq, now, blocked = (todo if action == "set" else todo[::-1]), set(already), False
                        for x in seq:  # independent statement of the order rule
                            blocked |= x != "mxcm" and any(y in now for y in ALL[ALL.index(x) + 1:4])
                            now ^= {x}
                        got = {o.key for o in R.ORDER if cam.peek(o.pa, 1)[0] == o.off}
                        assert ses.man["status"] == ("stopped" if blocked else "complete"), (already, action, names, ses.man["error"])
                        assert got == (set(already) if blocked else after) and len(cam.writes) == (0 if blocked else len(todo))
                        n += 1
    ok(f"all {n} combinations of starting state, action and names: right end state, or refused by the order rule with nothing written")
    cam, ses, text = run("set", pokes=off(*ALL))
    assert ses.man["status"] == "complete" and not cam.writes and text.count("left alone") == 5
    ok("setting what is already off writes nothing and says so")


def reborn(cam: SimCamera, **kw: Any) -> SimCamera:
    """The same camera memory at the next connection."""
    new = SimCamera(IMAGE, KEYS, **kw)
    new.mem[:] = cam.mem
    new.start = bytes(new.mem)
    return new


def test_state_guards() -> None:
    print("[4] State and firmware checks: every refusal leaves memory untouched")
    assert list(SHIPPED) == list(R.IDENTITY) and len(set(SHIPPED.values())) == 21 and all(len(bytes.fromhex(h)) == 32 for h in SHIPPED.values())
    for action in ("probe", "set", "restore"):
        cam, ses = SimCamera(IMAGE, KEYS), R.Session("selftest", action, ALL)
        with contextlib.redirect_stdout(io.StringIO()):
            R.exchange(cam, ses, action, ALL, KEYS, SHIPPED)
        assert ses.outcome[0] == "stopped" and "does not match firmware 3.10" in ses.outcome[1] and not cam.writes and cam.controls[-1] == "STOP_SENSER"
    ok("with the hashes as shipped, a camera with other firmware is refused")
    bad = [("firmware block " + n, a, ALL, {pa: bytes([IMAGE[pa - R.AVCAM_START] ^ 0xFF])}, n) for n, (pa, _s) in R.IDENTITY.items() for a in ("probe", "set", "restore")]
    bad += [(f"unowned option byte +{i}", a, ALL, {SRC + i: b"\1"}, "opt_src") for i in (2, 4, 5, 6, 7) for a in ("probe", "set", "restore")]
    bad += [(f"option byte +{i} = 2", a, ALL, {SRC + i: b"\2"}, "opt_src") for i in (0, 1, 3) for a in ("probe", "set", "restore")]
    bad += [(f"133/128 window +{i}", a, ALL, {WINDOW + i: b"\1"}, "pga_window") for i in range(8) for a in ("probe", "set", "restore")]
    bad += [(f"still copy +{i}", a, ALL, {COPY + i: b"\2"}, "opt_copy") for i in range(8) for a in ("probe", "set")]
    bad += [(f"selector {s}", a, ALL, {R.STATE[s][0]: b"\1"}, s) for s in ("sel_s1", "sel_s2") for a in ("probe", "set", "restore")]
    bad += [(f"{s} not stock", "set", ALL, {R.STATE[s][0]: b"\1"}, s) for s in ("gain_rec", "pga_mode", "ifmt_override", "pga_flags", "total_ov_hi", "total_ov_lo")]
    bad += [(f"descriptor +{i}", a, ALL, {DESC + i: bytes([R.DESCRIPTOR[i] ^ 1])}, "descriptor") for i in range(1, 32) for a in ("probe", "set", "restore")]
    bad += [(f"mode count {v}", a, ALL, {DESC: bytes([v])}, "descriptor") for v in (1, 2, 0x10, 0x13, 0x15, 0xFF) for a in ("probe", "set", "restore")]
    bad += [("descriptor not built", a, ALL, {DESC: bytes(32)}, "descriptor") for a in ("probe", "set", "restore")]
    bad += [("force switch", a, ALL, {REC + 0x90: bytes([v])}, "force switch") for v in (1, 0xFF) for a in ("probe", "set")]
    bad += [("stale still copy", "set", (k,), {COPY + R.BY_KEY[k].index: b"\1"}, "live view") for k in ("lim28", "shd", "lga")]
    for name, action, names, pokes, text in bad:
        cam, ses, out = run(action, names, pokes=pokes)
        assert ses.man["status"] == "stopped" and text in ses.man["error"] and not cam.writes and cam.mem == cam.start, (name, action, ses.man)
        assert "REVIEW NEEDED" in out
    ok(f"{len(bad)} bad states refused (each firmware block, unowned bytes, odd values, selectors, gain state, stale copy, mxcm descriptor and force switch)")
    cam, ses, _ = run("restore", pokes={**off(*ALL), COPY + 2: b"\7"})
    assert ses.man["status"] == "complete" and "opt_copy" in ses.man["notes"][0] and cam.writes == BACK
    cam, ses, _ = run("restore", ("lga",), pokes={**off("lga"), WINDOW: b"\1"})
    assert ses.man["status"] == "complete" and cam.writes == BACK[1:2] and "pga_window" in ses.man["notes"][0]
    for pokes, names, wire in (({WINDOW: b"\1", SRC + 7: b"\1", REC + 0x90: b"\1"}, ("mxcm",), BACK[:1]), ({DESC + 9: b"\0"}, ALL[:4], BACK[1:])):
        cam, ses, _ = run("restore", names, pokes={**off(*ALL), **pokes})
        assert ses.man["status"] == "complete" and cam.writes == wire and ses.man["notes"], ses.man
    ok("odd values in a block that no named correction uses are noted but do not block a restore")
    cam, ses, text = run("set", pokes={REC + 0x40: b"\1"})
    assert ses.man["status"] == "complete" and "differs from the shipped preset at +0x40" in text
    ok("a camera-specific record 0x3014d is reported, not refused")


def test_faults() -> None:
    print("[5] Faults in each of the five writes, STOP and interrupts")
    for nth in range(1, 6):
        for fault, text in (("reject", "0x81"), ("lose", "read-back mismatch"), ("neighbor", "read-back mismatch"), ("silent", "too short"), ("other_block", "mismatch"), ("record", "final check mismatch")):
            for action in ("set", "restore"):
                cam, ses, out = run(action, pokes=off(*ALL) if action == "restore" else {}, faults=(f"{fault}_{nth}",))
                assert ses.man["status"] == "stopped" and text in ses.man["error"], (fault, nth, ses.man["error"])
                states = [(s["write"], s["read_back"]) for s in ses.steps]
                if fault not in ("other_block", "record"):
                    assert len(cam.writes) == nth and states[:nth - 1] == [("accepted", "verified")] * (nth - 1)
                    assert states[nth - 1][1] != "verified" and states[nth:] == [("not_attempted",) * 2] * (5 - nth)
                    assert f"treat as unknown: {ses.steps[nth - 1]['name']}." in out
                assert "full power loss" in out
        cam, ses, _ = run("set", faults=(f"ctrl_c_in_send_{nth}",))
        assert ses.man["status"] == "stopped" and ses.man["stop"] == "stalled" and len(cam.writes) == nth - 1 and ses.steps[nth - 1]["write"] == "intent_recorded"
    ok("rejected, lost, stray or unanswered writes and Ctrl-C at write 1-5, a moving backup record: no further write, STOP sent, unknown byte named")
    for fault, text in (("read_status_0", "response 0x00"), ("bad_sequence", "sequence"), ("ctrl_c_while_reading", "KeyboardInterrupt")):
        cam, ses, _ = run("set", faults=(fault,))
        assert ses.man["status"] == "stopped" and text in ses.man["error"] and not cam.writes
    for reply in ((1, b""), (1, bytes(87)), (1, bytes(89)), (0x81, bytes(88))):
        cam = SimCamera(IMAGE, KEYS)
        cam.log_reply = reply
        cam, ses, _ = run("set", camera=cam)
        assert ses.man["status"] == "stopped" and "READ_HASP" in ses.man["error"] and len(cam.requests) == 1 and "hasp.bin" not in ses.man["files"]
    assert run("set", faults=("joined_log",))[1].man["status"] == "complete"
    ok("odd read replies, a malformed login log and Ctrl-C while reading stop before any write")
    for faults, status, stop in (((), "complete", "stalled"), (("no_stop_stall", "no_start_stall"), "complete", "completed"), (("stop_io_error",), "stop_failed", "failed"), (("stop_ctrl_c",), "stop_failed", "failed")):
        cam, ses, out = run("set", faults=faults)
        assert (ses.man["status"], ses.man["stop"], len(cam.writes)) == (status, stop, 5) and ("service mode" in out) == (stop == "failed")
    ok("STOP: a stall is normal, a real failure is reported as stop_failed")


def test_live() -> None:
    print("[6] The live path end to end, USB replaced: version check, mode switch, saved record")
    saved_sleep, old_umask = R.time.sleep, os.umask(0)
    R.time.sleep = lambda _s: None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            top, folders = Path(tmp), itertools.count()

            def live(action: str = "set", fw: str | None = "3.10", *, usb: Any = None, names: tuple[str, ...] = ALL) -> tuple[Any, SimUsb, dict[str, Any] | None, str]:
                usb, runs = usb or SimUsb(SimCamera(IMAGE, KEYS), SimStorage(IMAGE, KEYS)), top / f"r{next(folders)}"
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    try:
                        code: Any = R.run_live(action, names, fw, usb=usb, runs_dir=runs)
                    except KeyboardInterrupt:
                        code = "interrupt"
                    except R.Stop as exc:
                        assert "Nothing sent" in str(exc)
                        code = "refused"
                found = list(runs.glob("*/manifest.json"))
                if found:
                    assert runs.stat().st_mode & 0o777 == found[0].parent.stat().st_mode & 0o777 == 0o700
                    assert all(f.stat().st_mode & 0o777 == 0o600 for f in found[0].parent.iterdir())
                return code, usb, json.loads(found[0].read_text()) if found else None, out.getvalue()

            for fw in (None, "3.01"):
                code, usb, man, _ = live("probe", fw)
                assert code == "refused" and man is None and not usb.camera.controls and not usb.storage.controls
            ok("missing or wrong firmware version refused before any USB traffic")

            for salts in ((0x1234,), (0xFFFF,)):
                usb = SimUsb(SimCamera(IMAGE, KEYS, salts=salts), SimStorage(IMAGE, KEYS, salts=salts))
                code, usb, man, out = live(usb=usb)
                assert code == 0 and man["status"] == "complete" and usb.camera.writes == ON_WIRE and usb.camera.closed and usb.storage.closed
                assert usb.storage.controls == ["START_SENSER"] and not usb.storage.writes and out.count("RESULT:") == 1
            code, usb, man, _ = live("probe")
            assert code == 0 and man["status"] == "complete" and not usb.camera.writes
            code, usb, man, _ = live(usb=SimUsb(SimCamera(IMAGE, KEYS)))
            assert code == 0 and man["status"] == "complete"
            ok("Mass Storage to service mode to five writes, with and without wrapped salts on both sides; files 0600, folders 0700")

            never = SimStorage(IMAGE, KEYS, faults=("never_switches",))
            other = SimStorage(IMAGE, KEYS)
            other.product = b"PRINTER"
            for text, usb, message in (("camera does not come back", SimUsb(SimCamera(IMAGE, KEYS), never), "15 s"), ("not a Sony camera", SimUsb(SimCamera(IMAGE, KEYS), other), "not a Sony camera"),
                                       ("two cameras", SimUsb(SimCamera(IMAGE, KEYS), SimStorage(IMAGE, KEYS), extra=1), "exactly one"), ("no camera", SimUsb(SimCamera(IMAGE, KEYS), extra=-1), "exactly one")):
                code, usb, man, out = live(usb=usb)
                assert code == 1 and man["status"] == "stopped" and message in man["error"] and not usb.camera.controls, text
                assert ("may still be in service mode" in out) == ("full power loss" in out) == (text == "camera does not come back")
                assert ("never started" in out) == (text != "camera does not come back")
            ok("no camera, two cameras, another device, or no return after the switch: stopped, user told what to do")

            for faults, status, want in ((("close_error",), "cleanup_failed", 1), (("close_ctrl_c",), "cleanup_failed", "interrupt"), (("stop_ctrl_c",), "stop_failed", "interrupt"),
                                         (("stop_io_error", "close_error"), "stop_failed", 1), (("ctrl_c_while_reading",), "stopped", "interrupt"), (("lose_2", "close_error"), "stopped", 1)):
                code, usb, man, out = live(usb=SimUsb(SimCamera(IMAGE, KEYS, faults=faults)))
                assert (code, man["status"]) == (want, status) and man["error"] and "RESULT: complete" not in out, (faults, code, man["status"])
            ok("errors or Ctrl-C while closing USB or sending STOP are never reported as complete")

            real = R.Session.save
            for stage, status in (("write", "stopped"), ("final", "record_incomplete")):
                def full_disk(self: R.Session, _stage: str = stage) -> None:
                    third = len(self.steps) == 5 and self.steps[2]["write"] == "intent_recorded"
                    if self.dir and (third if _stage == "write" else self.man["status"] != "pending"):
                        raise OSError(28, "Simulated disk full")
                    real(self)
                R.Session.save = full_disk  # type: ignore[method-assign]
                code, usb, man, out = live()
                R.Session.save = real  # type: ignore[method-assign]
                assert code == 1 and "REVIEW NEEDED" in out and f"RESULT: {status}" in out
                assert len(usb.camera.writes) == (2 if stage == "write" else 5) and usb.camera.controls[-1] == "STOP_SENSER"
                assert man["status"] == ("stopped" if stage == "write" else "pending")
            ok("disk full before the third write: that write is not sent; at the end: reported as record_incomplete")

            class Closed(io.StringIO):
                def write(self, _s: str) -> int:
                    raise BrokenPipeError("Simulated closed terminal")

            cam, ses = SimCamera(IMAGE, KEYS), R.Session("selftest", "set", ALL)
            with contextlib.redirect_stdout(Closed()):
                R.exchange(cam, ses, "set", ALL, KEYS)
                assert ses.finish(*ses.outcome) == 0 and cam.controls[-1] == "STOP_SENSER"
            ok("closed terminal: the run still completes and sends STOP")
    finally:
        R.time.sleep = saved_sleep
        os.umask(old_umask)


def test_pyusb_layer() -> None:
    print("[7] The real USB classes on a fake pyusb")
    import types
    from unittest import mock

    class USBError(OSError):
        backend_error_code = None

    calls: list[Any] = []
    end = lambda a, t=2: types.SimpleNamespace(bEndpointAddress=a, bmAttributes=t)  # noqa: E731

    class Intf(list):
        bInterfaceClass = 8

    class Dev:
        idProduct, default_timeout = 0x0BFF, 0

        def __init__(self, sim: SimCamera, cls: int, product: int) -> None:
            self.sim, self.idProduct = sim, product
            self.intf = Intf([end(0x83, 3), end(0x81), end(0x02)])
            self.intf.bInterfaceClass = cls

        def __iter__(self) -> Any:
            return iter([[self.intf]])

        def get_active_configuration(self) -> Any:
            return {(0, 0): self.intf}

        def is_kernel_driver_active(self, i: int) -> bool:
            return self.idProduct == 0x0BFF

        def detach_kernel_driver(self, i: int) -> None:
            calls.append("detach")

        def read(self, ep: int, length: int, timeout: int) -> Any:
            assert (ep, timeout) == (0x81, 5000)
            import array
            return array.array("B", self.sim.read(length))

        def write(self, ep: int, data: bytes) -> None:
            assert ep == 0x02
            self.sim.write(data)

        def ctrl_transfer(self, kind: int, request: int, value: int, index: int, data: bytes) -> None:
            assert (kind, data) == (0x43, b"")  # out, vendor, recipient other
            try:
                self.sim.control(request, value, index)
            except R.PipeStall:
                raise USBError(32, "Pipe error") from None
            except R.Stop:
                raise USBError(5, "Input/Output Error") from None

    core, util, pkg = types.ModuleType("usb.core"), types.ModuleType("usb.util"), types.ModuleType("usb")
    util.CTRL_OUT, util.CTRL_TYPE_VENDOR, util.CTRL_RECIPIENT_OTHER = 0x00, 0x40, 0x03  # type: ignore[attr-defined]
    util.claim_interface = lambda d, i: calls.append("claim")  # type: ignore[attr-defined]
    util.release_interface = lambda d, i: calls.append("release")  # type: ignore[attr-defined]
    util.dispose_resources = lambda d: calls.append("dispose")  # type: ignore[attr-defined]
    core.USBError, pkg.core, pkg.util = USBError, core, util  # type: ignore[attr-defined]
    for faults, want, stop in (((), 0, "stalled"), (("stop_io_error",), 1, "failed")):
        cam, store = SimCamera(IMAGE, KEYS, faults=faults), SimStorage(IMAGE, KEYS)

        def find(find_all: bool, idVendor: int, _c: SimCamera = cam, _s: SimStorage = store) -> Any:
            assert find_all and idVendor == 0x054C
            return iter([Dev(_c, 255, 0x0336) if _s.switched else Dev(_s, 8, 0x0BFF)])

        core.find = find  # type: ignore[attr-defined]
        calls.clear()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(sys.modules, {"usb": pkg, "usb.core": core, "usb.util": util}), \
                mock.patch.object(R.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            code = R.run_live("set", ALL, "3.10", runs_dir=Path(tmp) / "runs")
            man = json.loads(next(Path(tmp).glob("runs/*/manifest.json")).read_text())
        assert code == want and man["stop"] == stop and cam.writes == ON_WIRE, man
        assert calls == ["detach", "claim", "release", "dispose", "claim", "release", "dispose"]
    ok("device search, endpoints, control stall against real error, claim and release")


def test_command_line() -> None:
    print("[8] The script itself, started from another folder")
    tool = str(Path(R.__file__).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        for args, code, text in ((["--dry-run", "probe"], 0, "PROBE RESULT: complete"), (["--dry-run", "set"], 0, "SET RESULT: complete"), (["--dry-run", "restore"], 0, "RESTORE RESULT: complete"),
                                 (["--dry-run", "set", "lim28", "mxcm"], 0, "SET RESULT: complete"), (["--live", "set"], 1, "Nothing sent"), (["--live", "set", "--firmware-shown", "3.01"], 1, "Nothing sent"),
                                 (["--dry-run", "set", "nonsense"], 2, "unknown name"), (["--dry-run", "probe", "pga"], 2, "give no names"), (["--dry-run"], 2, "choose probe")):
            done = subprocess.run([sys.executable, "-B", tool, *args], cwd=tmp, capture_output=True, text=True, timeout=60)
            assert done.returncode == code and text in done.stdout + done.stderr, (args, done)
    ok("dry runs complete; a missing or wrong firmware version and wrong arguments are refused")


if __name__ == "__main__":
    assert __debug__, "run without -O"
    print(f"all_overrides.py sha256 {R.sha(Path(R.__file__).read_bytes())}\nAll camera replies and memory are SYNTHETIC.")
    tests = (test_login, test_guards, test_actions, test_state_guards, test_faults, test_live, test_pyusb_layer, test_command_line)
    chosen = [int(a) for a in sys.argv[1:]] or list(range(1, len(tests) + 1))
    for i in chosen:
        tests[i - 1]()
    print(f"{'OVERALL' if len(chosen) == len(tests) else f'SECTIONS {chosen}'}: PASS ({count} groups)")
