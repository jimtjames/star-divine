#!/usr/bin/env python3
"""Turn five RAW corrections off or back on, in RAM only. Sony ILCE-7RM3, firmware 3.10 only.

  pga    133/128 digital gain       PA 0x046435F5   0x00 stock, 0x10 off
  lim28  star eater                 PA 0x0466167B   0x00 stock, 0x01 off
  shd    lens / sensor shading      PA 0x0466167D   0x00 stock, 0x01 off
  lga    left/right row gain        PA 0x0466167A   0x00 stock, 0x01 off
  mxcm   PDAF neighbor crosstalk    PA 0x0435778C   0x14 stock, 0x00 off   (stock is not zero here)

  all_overrides.py MODE probe                 read only
  all_overrides.py MODE set     [NAME ...]    turn the named corrections off (default: all five)
  all_overrides.py MODE restore [NAME ...]    turn them back on (default: all five)
  MODE: --dry-run (simulated camera, no USB)  |  --live --firmware-shown 3.10
  all_overrides.py --list                     list Sony USB devices, sends nothing

Set order is always pga, lim28, shd, lga, mxcm; restore runs in reverse. mxcm is independent of the other four, so it may also
be changed alone at any time. One login covers the whole run.
After set or restore, let live view run before shooting. Switching the camera off reset all five in our test, so run set again afterwards.
RAW files do not record the overrides: take flats and darks in the same state as the lights.

--firmware-shown is the version in the camera's own menu. Before any write, the tool also compares 21 blocks of camera memory
with the SHA-256 of the same blocks in firmware 3.10, and refuses if one differs.

NOT flash-free: every login, probe included, makes Sony's firmware replace the oldest of ten entries in its own login log
(/setting/.hasp) and call sync(). If the diagnostic log /setting/.etools exists, every login and every override written, restore
included, also rewrites that 4096-byte file and replaces an old entry. The overrides themselves are never saved to flash.

Success is exit code 0 and "RESULT: complete". Anything else: stop, full power loss (switch off, unplug USB, remove the
battery) and find out why. Nothing is retried or rolled back automatically. "complete" says nothing about images or recovery.

The login keys in senser_keys.py come from Sony-PMCA-RE (MIT, Copyright (c) 2015 ma1co).
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import struct
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RUNS_DIR = HERE / "runs"
EXPECTED_FW = "3.10"
FLASH_NOTICE = ("Logging in replaces the oldest of ten entries in Sony's own login log on camera flash (/setting/.hasp) and calls "
                "sync(), which can flush unrelated pending writes. If /setting/.etools exists, each login and each override written also "
                "replaces an old entry in that log.")


class Stop(Exception):
    """A stop rule fired: refusal, error response, mismatch or timeout."""


class Refused(Stop):
    """Something outside the fixed lists was blocked before it was sent."""


class PipeStall(Stop):
    """The camera stalled a control request (LIBUSB_ERROR_PIPE). Normal for START and STOP on this body."""


# --- what may be read and written --------------------------------------------------------------------------------

@dataclass(frozen=True)
class Override:
    key: str
    title: str
    block: str              # the STATE read that contains the byte
    index: int
    off: int                # value that turns the correction off
    stock: int = 0
    ordered: bool = True    # part of the fixed order pga, lim28, shd, lga

    @property
    def pa(self) -> int:
        return STATE[self.block][0] + self.index


AVCAM_START, AVCAM_END = 0x035C6000, 0x04732100  # where the camera firmware (av-cam.bin) sits in memory
# name -> (PA, size). Compared with IDENTITY_SHA256 before any write.
IDENTITY = {
    "lirohdr": (0x035C6000, 64),
    "text_capture": (0x038F7000, 4096),
    "text_lga_still": (0x03987000, 4096),
    "text_lga_monitor": (0x03988000, 4096),
    "text_opt_copy": (0x039BA000, 4096),      # copies the option block for each job
    "text_job": (0x039BB000, 4096),
    "text_lim28": (0x039BC000, 4096),
    "text_agcdrv": (0x03B66000, 4096),
    "text_pgadrv": (0x03BCE000, 4096),        # reads the 133/128 override
    "text_opt_writer": (0x03D30000, 4096),    # Sony's own writer of the option block
    "text_lga_prelight": (0x03D32000, 4096),
    "ptr_opt_src": (0x0472EA00, 4),
    "ptr_opt_copy": (0x0472C804, 4),
    "ptr_pga": (0x0472DB80, 4),
    "text_descriptor": (0x0395C000, 4096),    # builds the mxcm descriptor
    "text_selector": (0x0398B000, 4096),      # reads its mode count, the mxcm byte
    "text_params": (0x0398C000, 4096),
    "text_setters": (0x03CD4000, 4096),       # writes the mxcm bypass bit
    "tables": (0x03E20F20, 0x390),
    "mode_tables": (0x03F15F44, 0x3C),
    "ptr_record": (0x04731FC8, 4),
}
# SHA-256 of the same blocks in Sony's firmware 3.10.
IDENTITY_SHA256 = {
    "lirohdr": "db5a0c9763e15c72054cd6c35a1871ca9faa2e0bd85df5ae5a1a5a5c8e467084",
    "text_capture": "c4480c055cb605b38713e844f7e95aa9c2c693781020082ab4db135bfdcf644a",
    "text_lga_still": "b739265060f482d2466abdb7c79eae524ccdca04f965a18ba58c1ae3961b3d45",
    "text_lga_monitor": "b9ad398556911ccdc73be8af7c456d57b121757d56667bbbd377a86d607e9b81",
    "text_opt_copy": "7fecd43d47284a0ff8accf48923e1d04d51f5c2784de1d3eacf6442a43d79a7c",
    "text_job": "8db263244221ee7fa241509bdb13baca63a628111f320319c9b0fb1a65b3ed95",
    "text_lim28": "d57fa55260b58df5dbf289afdfb15e325022f6c81434fcece78e8e322744a252",
    "text_agcdrv": "cd944ee62dbac543b2a94b6735ff040d3c861681caaeb3c1705e73e537066c77",
    "text_pgadrv": "8a7ac5c0af30e52874aecced0c151d099ac912e885ba38d4e1c9f7996ba1eb9b",
    "text_opt_writer": "c0df9c7c5d70c973faec56ad27f3b9321094ca199a357e09b38427e26c758222",
    "text_lga_prelight": "8290b57ceab0fb8002553232ad7d978fbedaf269d067f66fb75bfee6c057446a",
    "ptr_opt_src": "66dc5e9db4e58b3ca1f9b64afcfbf68e72d1dc1fce35486703976d37e4275098",
    "ptr_opt_copy": "41c5280820a59c30c006c7926a03a21fd81d8f5a040704d8e22c4aeccc355d16",
    "ptr_pga": "e8c07988172ffd92a682af5427e78340e3450d132fc1b96df433b9f6ce87ba52",
    "text_descriptor": "c055fdea1339cad67b9f382413e1bce196e5e84f902910a4ea3252deadfcc300",
    "text_selector": "2bf11e8ef8a79cc29ee3e3b35d06ae6534de5b0a98ef4848b3e47068223635cc",
    "text_params": "3f6c59baa587590a8c498947c960fdfd2d4f731a86c8f3ec42a220a81e1680e9",
    "text_setters": "d4569dc642c77682b677dd4907d1241950e33b91533d901fc6c8e0623cf7c34b",
    "tables": "9ba5cb8f014b632d6b268bf6993120230e7d0889e340266397af1d046bf552f7",
    "mode_tables": "d37f25a32904bb05f4a9b55df1256d6137faa7e59474ec09cac84ed2e0056f78",
    "ptr_record": "fd3a0fb444ab40473ce8596a67ad1608d41f2c4f21eabc3e81c1fd18ecd0d56c",
}
# The mxcm descriptor as the firmware's constructor builds it: mode count, 2, 2, padding, seven table addresses.
DESCRIPTOR = bytes([0x14, 2, 2, 0]) + struct.pack(
    "<7I", 0x63F15F44, 0x63F15F6C, 0x63F15F58, 0x63E21070, 0x63E20F20, 0x63E21190, 0x63E21040)
# Start of backup record 0x3014d as shipped. This is a write-back mirror: read only, never written here.
RECORD = bytes.fromhex("00005f0100004203" "01005f0100000000").ljust(0x20, b"\0") + bytes.fromhex("000001").ljust(0x10, b"\0") + \
    bytes.fromhex("0000a6030000b208d200aa04").ljust(0x20, b"\0") + bytes.fromhex("0000d200").ljust(0x10, b"\0") + \
    bytes.fromhex("a00300000000fd03").ljust(0xA0, b"\0")
FORCE = 0x90  # its force switch for the mxcm stage: 0 = none
STATE = {
    "opt_src": (0x0466167A, 8),       # still-image option block: +0 LGA, +1 Lim28, +3 SHD
    "opt_copy": (0x0466166B, 8),      # the camera's per-job copy of it
    "pga_window": (0x046435F0, 8),    # +5 is the high byte of the 133/128 override
    "sel_s1": (0x040EAA20, 4),
    "sel_s2": (0x040EF140, 4),
    "gain_rec": (0x0434323C, 4),
    "pga_mode": (0x0461D1F3, 1),
    "ifmt_override": (0x046435FC, 2),
    "pga_flags": (0x0466C4E3, 8),
    "total_ov_hi": (0x04665F51, 1),
    "total_ov_lo": (0x04665F93, 1),
    "descriptor": (0x0435778C, 32),   # +0 is the mxcm byte: at 0 modes, every mode is bypassed
    "record": (0x04338800, 0x100),
}
READS = {**IDENTITY, **STATE}
STOCK = {n: {"gain_rec": b"\x0f\x00\x0f\x00", "descriptor": DESCRIPTOR}.get(n, bytes(size))
         for n, (_pa, size) in STATE.items() if n != "record"}  # the record may hold values of this one camera

ORDER = (  # set order; restore runs in reverse
    Override("pga", "133/128 gain", "pga_window", 5, 0x10),
    Override("lim28", "star eater", "opt_src", 1, 0x01),
    Override("shd", "lens shading", "opt_src", 3, 0x01),
    Override("lga", "left/right gain", "opt_src", 0, 0x01),
    Override("mxcm", "PDAF crosstalk", "descriptor", 0, 0x00, stock=0x14, ordered=False),
)
BY_KEY = {o.key: o for o in ORDER}
WRITES = frozenset((o.pa, v) for o in ORDER for v in (o.stock, o.off))  # the only ten packets that can ever be sent


@dataclass(frozen=True)
class Step:
    override: Override
    old: int
    new: int


def label(o: Override, value: int) -> str:
    return {o.stock: "stock", o.off: "OFF"}.get(value, f"unknown 0x{value:02x}")


def block_problems(name: str, data: bytes) -> list[str]:
    """Owned bytes must be stock or off; every other byte must be stock."""
    allowed = {o.index: (o.stock, o.off) for o in ORDER if o.block == ("opt_src" if name == "opt_copy" else name)}
    bad = [f"+{i}=0x{v:02x}" for i, v in enumerate(data) if v not in allowed.get(i, (STOCK[name][i],))]
    return [f"unexpected value in {name} ({data.hex()}): {', '.join(bad[:4])}{', ...' if len(bad) > 4 else ''}"] if bad else []


def make_plan(state: dict[str, bytes], action: str, names: tuple[str, ...]) -> tuple[list[Step], list[str], list[str]]:
    """-> (steps, reasons not to write, notes). Corrections already in the requested state are left alone."""
    steps, bad, notes = [], [], []
    for n in ("sel_s1", "sel_s2"):
        if any(state[n]):
            bad.append(f"service selector {n} not zero ({state[n].hex()})")
    # An odd value elsewhere must not stand in the way of a restore; it is then only noted.
    needed = {"opt_src": any(o.ordered for o in ORDER if o.key in names), "pga_window": "pga" in names, "descriptor": "mxcm" in names, "opt_copy": False}
    for n, hard in needed.items():
        (bad if hard or action != "restore" else notes).extend(block_problems(n, state[n]))
    if state["record"][FORCE]:
        (notes if action == "restore" else bad).append(f"mxcm: the stage's own force switch in record 0x3014d is 0x{state['record'][FORCE]:02x}, expected 0")
    if state["record"] != RECORD:
        notes.append("record 0x3014d differs from the shipped preset at " + ", ".join(
            f"+0x{i:02x}" for i, (a, b) in enumerate(zip(state["record"], RECORD)) if a != b))
    if action == "probe":
        return steps, bad, notes

    now = {o.key: state[o.block][o.index] for o in ORDER}
    for o in ORDER if action == "set" else reversed(ORDER):
        new = o.off if action == "set" else o.stock
        if o.key not in names:
            continue
        if now[o.key] == new:
            notes.append(f"{o.key} was already {label(o, new)}, left alone")
            continue
        later = [p.key for p in ORDER[ORDER.index(o) + 1:] if o.ordered and p.ordered and now[p.key] != p.stock]
        if later:
            bad.append(f"{o.key} cannot be changed while {', '.join(later)} is off (fixed order: {', '.join(p.key for p in ORDER if p.ordered)}); restore {', '.join(later)} first")
        if action == "set" and o.block == "opt_src" and state["opt_copy"][o.index]:
            bad.append(f"{o.key}: the still copy is off while the source is stock; let live view run first")
        if action == "set" and o.key == "pga":
            bad += [f"{n} is {state[n].hex()}, expected {STOCK[n].hex()} before changing pga"
                    for n in ("gain_rec", "pga_mode", "ifmt_override", "pga_flags", "total_ov_hi", "total_ov_lo") if state[n] != STOCK[n]]
        steps.append(Step(o, now[o.key], new))
        now[o.key] = new
    return steps, bad, notes


# --- packets -----------------------------------------------------------------------------------------------------

START, STOP = (1, 0x37FF, 0xD7AA), (1, 0xC800, 0x2855)
CONTROL_NAMES = {START: "START_SENSER", STOP: "STOP_SENSER"}
AUTH_FMT, HDR_FMT = ">HH512s", "<IHHBBBB"  # login: ~code, salt, data; service: size, function, sequence, 3 flags, response
HDR_SIZE, BULK = struct.calcsize(HDR_FMT), 512
FN_INFO, FN_MEMORY = 0x0010, 0xFF03
READ_LOG_BODY, LOG_SIZE = b"\x00\x00\x1f\x00\x00", 88  # Sony's login log: header + ten 8-byte entries


def login_code(raw: int, salt: int) -> int:
    """The camera sends ~(code + salt) as 16 bits, so undo it as 16 bits: the sum may pass 65535 and wrap.

    The older scripts leave out the last mask. A correct login then reads as code - 65536 (seen live: -65530 for 6),
    about once in 780 runs."""
    return ((~raw & 0xFFFF) - salt) & 0xFFFF


def check_write(body: bytes, step: Step) -> str:
    """Last check before the wire: one byte, one of the ten known packets, and the one this step is for."""
    if len(body) != 9:
        raise Refused(f"write body of {len(body)} B refused, exactly 9 required")
    pa, size, value = struct.unpack("<IIB", body)
    if size != 1 or (pa, value) not in WRITES or (pa, value) != (step.override.pa, step.new) or {step.old, step.new} != {step.override.stock, step.override.off}:
        raise Refused(f"write (0x{pa:08x}, size {size}, 0x{value:02x}) refused")
    return f"WRITE_MEM(0x{pa:08x},1,0x{value:02x})"


def read_exact(driver: Any, length: int) -> bytes:
    out, empty = bytearray(), 0
    while len(out) < length:
        chunk = driver.read(length - len(out))
        empty = 0 if chunk else empty + 1
        if empty > 4:
            raise Stop(f"USB read stalled ({len(out)}/{length} B)")
        out += chunk
    return bytes(out)


class Link:
    """Everything sent to the camera goes through here. Reads and writes outside the fixed lists cannot be sent."""

    def __init__(self, driver: Any, session: Session, *, may_write: bool = False) -> None:
        self.driver, self.session, self.may_write, self.seq = driver, session, may_write, 1

    def control(self, request: tuple[int, int, int]) -> str:
        """-> "completed" or "stalled"."""
        if request not in CONTROL_NAMES:
            raise Refused(f"control request {request} refused")
        name = CONTROL_NAMES[request]
        self.session.log("control_out", name=name)
        try:
            self.driver.control(*request)
        except PipeStall as exc:
            self.session.log("control_stall", name=name, error=str(exc))
            return "stalled"
        return "completed"

    def login_packet(self, cmd: int, data: bytes = b"") -> tuple[int, bytes]:
        if cmd not in (1, 3, 5) or len(data) > 512:
            raise Refused(f"login command {cmd} with {len(data)} B refused")
        self.session.log("login_out", cmd=cmd, bytes=len(data))
        self.driver.write(struct.pack(AUTH_FMT, ~cmd & 0xFFFF, 0, data))
        raw, salt, reply = struct.unpack(AUTH_FMT, read_exact(self.driver, struct.calcsize(AUTH_FMT)))
        code = login_code(raw, salt)
        self.session.log("login_in", cmd=cmd, code=code, raw=raw, salt=salt, wrapped=code + salt > 0xFFFF, byte0=reply[0])
        return code, reply

    def login(self, keys: list[bytes] | None) -> None:
        """Three challenge rounds. keys is None on the Mass Storage side, which only wants the first four bytes back."""
        for i in range(3):
            code, challenge = self.login_packet(1)
            if code != 8:
                raise Stop(f"unexpected login challenge code {code} in round {i + 1}")
            answer = hashlib.sha256(challenge + keys[i] if keys else challenge[:4]).digest()
            code, _ = self.login_packet(3, b"\x01" + answer)
            if code != 4:
                raise Stop(f"unexpected login verify code {code} in round {i + 1}")
        code, reply = self.login_packet(5)
        if code != 6 or reply[0] != 1:
            raise Stop(f"login failed: final code {code}, result byte {reply[0]}")

    def _exchange(self, name: str, function: int, body: bytes) -> tuple[int, bytes]:
        seq, log = self.seq, self.session.log
        self.driver.write(struct.pack(HDR_FMT, len(body), function, seq, 0, 0, 0, 0) + body)
        raw = b""
        for _ in range(5):  # always ask for a full bulk packet: some replies carry header and data in one
            raw = self.driver.read(BULK)
            if raw:
                break
        if len(raw) < HDR_SIZE:
            raise Stop(f"{name}: reply header too short ({len(raw)} B)")
        size, got_fn, got_seq, *_flags, response = struct.unpack_from(HDR_FMT, raw)
        if (got_fn, got_seq) != (function, seq):
            raise Stop(f"{name}: reply for function 0x{got_fn:04x} sequence {got_seq}, expected 0x{function:04x} {seq}")
        data, empty = bytearray(raw[HDR_SIZE:]), 0
        if size > 4096 or len(data) > size:
            raise Stop(f"{name}: reply of {max(size, len(data))} B is larger than allowed")
        while len(data) < size:
            chunk = self.driver.read(-(-(size - len(data)) // BULK) * BULK)
            empty = 0 if chunk else empty + 1
            if empty > 4 or len(data) + len(chunk) > size:
                raise Stop(f"{name}: data stalled or overran at {len(data)}/{size} B")
            data += chunk
        self.seq += 1
        log("service_in", name=name, seq=seq, response=response, bytes=len(data), sha256=sha(bytes(data)))
        return response, bytes(data)

    def read_log(self) -> bytes:
        self.session.log("service_out", name="READ_HASP", seq=self.seq)
        response, data = self._exchange("READ_HASP", FN_INFO, READ_LOG_BODY)
        if response != 1 or len(data) != LOG_SIZE:
            raise Stop(f"READ_HASP returned response 0x{response:02x} with {len(data)} B, expected 0x01 with {LOG_SIZE} B")
        return data

    def read(self, name: str) -> bytes:
        if name not in READS:
            raise Refused(f"read {name!r} refused")
        pa, size = READS[name]
        self.session.log("service_out", name=f"READ_MEM(0x{pa:08x},{size})", seq=self.seq)
        response, data = self._exchange(name, FN_MEMORY, struct.pack("<II", pa, size))
        if response != 1 or len(data) != size:
            raise Stop(f"read {name} failed: response 0x{response:02x}, {len(data)} of {size} B")
        return data

    def write(self, step: Step, record: dict[str, Any]) -> None:
        if not self.may_write:
            raise Refused("this run is read-only")
        body = struct.pack("<IIB", step.override.pa, 1, step.new)
        name = check_write(body, step)
        self.session.log("service_write_out", name=name, seq=self.seq, body_hex=body.hex())
        record["write"] = "intent_recorded"
        try:
            self.session.save()  # the attempt must be on disk before it is sent
        except OSError:
            record["write"] = "not_attempted"
            raise
        response, data = self._exchange(name, FN_MEMORY, body)
        if response != 1 or data:
            raise Stop(f"{name} returned response 0x{response:02x} with {len(data)} B")
        record["write"] = "accepted"


# --- session record ----------------------------------------------------------------------------------------------

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def private(path: Path, mode: int) -> None:
    """Owner-only whatever the umask is. Under sudo, hand it to the invoking user."""
    os.chmod(path, mode)
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))


def provenance() -> dict[str, str]:
    out = {"all_overrides.py": sha(Path(__file__).resolve().read_bytes()), "python": sys.version.split()[0], "pyusb": "not installed"}
    with contextlib.suppress(Exception):
        from importlib.metadata import version
        out["pyusb"] = version("pyusb")
    return out


class Session:
    """Transcript and result of one run. With runs_dir, everything is also kept on disk."""

    def __init__(self, mode: str, action: str, names: tuple[str, ...], runs_dir: Path | None = None) -> None:
        self.t0, self.events, self.dir = time.monotonic(), [], None
        self.outcome: tuple[str, str | None] = ("not_started", None)  # how the exchange itself ended, before USB is closed
        self.steps: list[dict[str, Any]] = []
        self.man: dict[str, Any] = {
            "tool": "all_overrides", "mode": mode, "action": action, "names": list(names),
            "started_utc": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "status": "pending", "error": None,
            "expected_fw": EXPECTED_FW, "camera_flash": FLASH_NOTICE, "provenance": provenance(), "steps": self.steps,
            "stop": "not_attempted", "recovery": "unconfirmed", "notes": [], "files": {}}
        if runs_dir:
            if not runs_dir.exists():
                runs_dir.mkdir(parents=True)
                private(runs_dir, 0o700)
            self.dir = runs_dir / f"{self.man['started_utc']}_{'-'.join((action, *(names if len(names) < len(ORDER) else ())))}"
            self.dir.mkdir(mode=0o700)
            private(self.dir, 0o700)
            self.save()

    def log(self, kind: str, **fields: Any) -> None:
        self.events.append({"t": round(time.monotonic() - self.t0, 4), "kind": kind, **fields})

    def say(self, text: str) -> None:
        self.log("note", text=text)
        with contextlib.suppress(OSError, ValueError):  # a closed terminal must not skip cleanup
            print(text, flush=True)

    def _new_file(self, path: Path, data: bytes) -> None:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
            private(path, 0o600)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())

    def keep(self, name: str, data: bytes) -> None:
        if self.dir:
            self._new_file(self.dir / name, data)
        self.man["files"][name] = {"bytes": len(data), "sha256": sha(data)}

    def save(self) -> None:
        """Transcript, then manifest, each through a temporary file. Raises OSError on failure."""
        if self.dir:
            for name, text in (("transcript.jsonl", "".join(json.dumps(e) + "\n" for e in self.events)),
                               ("manifest.json", json.dumps(self.man, indent=2) + "\n")):
                tmp = self.dir / (name + ".tmp")
                tmp.unlink(missing_ok=True)
                self._new_file(tmp, text.encode())
                tmp.replace(self.dir / name)

    def finish(self, status: str, error: str | None) -> int:
        """Save first, then report. -> exit code."""
        man, folder = self.man, self.dir
        man["status"], man["error"] = status, error
        try:
            self.save()
        except OSError as exc:
            self.dir = None
            man["status"], man["error"] = "record_incomplete", f"{error or 'exchange ' + status}; saving failed: {exc}"
        ok, say = man["status"] == "complete", self.say
        say(f"{man['action'].upper()} RESULT: {man['status']}" + (f" ({man['error']})" if man["error"] else ""))
        for s in self.steps:
            say(f"  {s['name']:6s} 0x{s['old']:02x} -> 0x{s['new']:02x}   write {s['write']}, read-back {s['read_back']}")
        for n in man["notes"]:
            say(f"  note: {n}")
        started = any(e["kind"] == "control_out" for e in self.events)
        if started and man["stop"] in ("not_attempted", "failed"):
            say(f"STOP_SENSER {man['stop'].replace('_', ' ')}: the camera may still be in service mode.")
        if not ok:
            unsure = [s["name"] for s in self.steps if s["write"] != "not_attempted" and s["read_back"] != "verified"]
            if unsure:
                say(f"NOT verified, treat as unknown: {', '.join(unsure)}.")
            say("REVIEW NEEDED before any further run. Do not retry. To recover: switch off, unplug USB and remove the battery "
                "(full power loss)." if started else "The login was never started, so no setting was read or changed. Fix the cause first.")
        elif self.steps:
            say("Let live view run before shooting: the camera picks the new values up with its next job.")
        if started:
            say("Recovery is not confirmed by this tool: unplug USB and check normal shooting before going on.")
        if folder:
            say(f"Session {'saved' if self.dir else 'record is INCOMPLETE'}: {folder}")
        return 0 if ok else 1


# --- the exchange ------------------------------------------------------------------------------------------------

def load_keys() -> list[bytes]:
    from senser_keys import KEYS  # imported late, so that no root-owned __pycache__ is written under sudo
    return KEYS


def show_state(session: Session, state: dict[str, bytes]) -> None:
    session.say("  correction               setting   last still job")
    for o in ORDER:
        copy = label(o, state["opt_copy"][o.index]) if o.block == "opt_src" else "-"
        session.say(f"  {o.key:6s} {o.title:16s}  {label(o, state[o.block][o.index]):8s}  {copy}")


def exchange(driver: Any, session: Session, action: str, names: tuple[str, ...], keys: list[bytes],
             identity: dict[str, str] = IDENTITY_SHA256) -> None:
    """Log in, check, write, read back, STOP. Sets session.outcome; re-raises only interrupts."""
    man, link = session.man, Link(driver, session, may_write=action != "probe")
    status, error, interrupt = "stopped", None, None
    try:
        link.control(START)
        link.login(keys)
        session.keep("hasp.bin", link.read_log())
        for n in IDENTITY:
            data = link.read(n)
            session.keep(f"pre_{n}.bin", data)
            if sha(data) != identity[n]:
                raise Stop(f"{n} does not match firmware {EXPECTED_FW}; nothing written")
        session.say(f"  firmware check: all {len(IDENTITY)} blocks match {EXPECTED_FW}")

        state = {n: link.read(n) for n in STATE}
        man["before"] = {n: v.hex() for n, v in state.items()}
        show_state(session, state)
        plan, problems, notes = make_plan(state, action, names)
        man["notes"] += notes
        man["problems"] = problems
        odd = {n: state[n].hex() for n, v in STOCK.items() if state[n] != v}
        man["all_stock_before"] = not odd
        if problems:
            raise Stop(("" if action == "probe" else "nothing written: ") + "; ".join(problems))
        if action == "probe":
            session.say("  Not a stock baseline: " + ", ".join(f"{n} {v}" for n, v in odd.items()) if odd else "  Every setting read is stock.")
        session.steps += [{"name": s.override.key, "pa": f"0x{s.override.pa:08x}", "old": s.old, "new": s.new,
                           "write": "not_attempted", "read_back": "not_attempted"} for s in plan]
        now = {n: state[n] for n in ("opt_src", "pga_window", "descriptor", "record")}  # the record must never move
        for step, record in zip(plan, session.steps):
            block, i = step.override.block, step.override.index
            link.write(step, record)
            want = now[block][:i] + bytes([step.new]) + now[block][i + 1:]
            record["read_back"] = "attempted"
            after = link.read(block)
            if after != want:
                record["read_back"] = "mismatch"
                raise Stop(f"read-back mismatch after {step.override.key}: {after.hex()}, expected {want.hex()}")
            record["read_back"], now[block] = "verified", after
        if plan:
            final = {n: link.read(n) for n in now}
            man["after"] = {n: v.hex() for n, v in final.items()}
            if final != now:
                raise Stop(f"final check mismatch: {man['after']}")
            session.say("  now: " + ", ".join(f"{o.key} {label(o, final[o.block][o.index])}" for o in ORDER))
            if any(s.override.key == "mxcm" and s.new == s.override.off for s in plan):
                session.say("  mxcm: take flats in this state too. The greens next to phase-detect pixels now read about 0.4 to 0.9 % higher.")
        status = "complete"
    except BaseException as exc:  # noqa: BLE001 - always record and clean up; interrupts are re-raised below
        error = str(exc) if isinstance(exc, Stop) else f"{type(exc).__name__}: {exc}"
        interrupt = None if isinstance(exc, Exception) else exc
    try:
        man["stop"] = link.control(STOP)
    except BaseException as exc:  # noqa: BLE001
        man["stop"] = "failed"
        interrupt = interrupt or (None if isinstance(exc, Exception) else exc)
        note = f"STOP_SENSER failed: {type(exc).__name__}: {exc}"
        status, error = ("stop_failed" if status == "complete" else status), f"{error}; {note}" if error else note
    session.outcome = (status, error)
    if interrupt is not None:
        raise interrupt


# --- live USB ----------------------------------------------------------------------------------------------------

class UsbDriver:
    """One claimed USB interface (pyusb)."""

    def __init__(self, dev: Any) -> None:
        import usb.core
        import usb.util
        self.core, self.util, self.dev = usb.core, usb.util, dev
        dev.default_timeout = 5000
        with contextlib.suppress(NotImplementedError):
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
                time.sleep(0.5)
        usb.util.claim_interface(dev, 0)
        ends = [e.bEndpointAddress for e in dev.get_active_configuration()[(0, 0)] if e.bmAttributes == 2]
        self.ep_in, self.ep_out = next((e for e in ends if e & 0x80), None), next((e for e in ends if not e & 0x80), None)
        if self.ep_in is None or self.ep_out is None:
            self.close()
            raise Stop("bulk endpoints not found on USB interface 0")

    def _call(self, what: str, fn: Any, *args: Any) -> Any:
        try:
            return fn(*args)
        except self.core.USBError as exc:
            if what == "control" and (getattr(exc, "backend_error_code", None) == -9 or exc.errno == 32):
                raise PipeStall(f"control stall: {exc}") from exc
            raise Stop(f"USB {what} error: {exc}") from exc

    def read(self, length: int) -> bytes:
        return self._call("read", self.dev.read, self.ep_in, length, 5000).tobytes()

    def write(self, data: bytes) -> None:
        self._call("write", self.dev.write, self.ep_out, data)

    def control(self, request: int, value: int, index: int) -> None:
        kind = self.util.CTRL_OUT | self.util.CTRL_TYPE_VENDOR | self.util.CTRL_RECIPIENT_OTHER
        self._call("control", self.dev.ctrl_transfer, kind, request, value, index, b"")

    def clear_halt(self) -> None:
        self._call("clear_halt", self.dev.clear_halt, self.ep_in)

    def close(self) -> None:
        for fn, args in ((self.util.release_interface, (self.dev, 0)), (self.util.dispose_resources, (self.dev,))):
            with contextlib.suppress(Exception):
                fn(*args)


class Usb:
    """Finds the camera. The tests replace this class."""

    def __init__(self) -> None:
        try:
            import usb.core
        except ImportError:
            raise Stop("pyusb is not installed in this Python. Nothing sent.") from None
        self.core = usb.core

    def devices(self) -> list[tuple[str, Any, str]]:
        """-> (kind, device, description) of every Sony USB device; sends nothing beyond normal USB enumeration."""
        out = []
        for dev in self.core.find(find_all=True, idVendor=0x054C):
            intf = next((i for cfg in dev for i in cfg), None)
            cls = intf.bInterfaceClass if intf is not None else None
            kind = "storage" if cls == 8 else "service" if (cls, dev.idProduct) == (255, 0x0336) else "other"
            out.append((kind, dev, f"054c:{dev.idProduct:04x} class {cls} ({kind})"))
        return out

    def open(self, dev: Any) -> Any:
        return UsbDriver(dev)


def storage_check(driver: Any, session: Session) -> None:
    """Read-only SCSI check that the Mass Storage device is a Sony camera."""
    tag = 0

    def scsi(name: str, cdb: bytes, length: int) -> tuple[int, bytes]:
        nonlocal tag
        tag += 1
        session.log("scsi_out", name=name, tag=tag)
        driver.write(struct.pack("<4sIIBBB16s", b"USBC", tag, length, 0x80 if length else 0, 0, len(cdb), cdb))
        data, stalled = b"", False
        if length:
            try:
                data = read_exact(driver, length)
            except Stop as exc:
                stalled = True
                session.log("scsi_stall", name=name, error=str(exc))
                driver.clear_halt()
        sig, got, _left, status = struct.unpack("<4sIIB", read_exact(driver, 13))
        if (sig, got) != (b"USBS", tag) or (stalled and status == 0):
            raise Stop(f"bad Mass Storage reply to {name}")
        return status, data

    def ready() -> None:
        if scsi("TEST_UNIT_READY", bytes(6), 0)[0] != 0:
            status, data = scsi("REQUEST_SENSE", b"\x03\x00\x00\x00\x12\x00", 18)
            if status != 0 or len(data) != 18:
                raise Stop("REQUEST SENSE failed")

    ready()
    status, head = scsi("INQUIRY", b"\x12\x00\x00\x00\x05\x00", 5)
    total = 5 + head[4] if status == 0 and len(head) == 5 else 0
    if not 36 <= total <= 255:
        raise Stop(f"INQUIRY failed (status {status}, length {total})")
    status, info = scsi("INQUIRY", bytes([0x12, 0, 0, 0, total, 0]), total)
    vendor, product = (info[a:b].decode("latin1").rstrip(" \0") for a, b in ((8, 16), (16, 32)))
    if status != 0 or vendor != "Sony" or product not in ("DSC", "Camcorder"):
        raise Stop(f"Mass Storage device is not a Sony camera: {vendor!r} {product!r}")
    ready()


def connect(usb: Any, session: Session) -> Any:
    """-> open service-mode driver, switching the camera over from Mass Storage if needed."""
    found = [d for d in usb.devices() if d[0] in ("storage", "service")]
    if len(found) != 1:
        raise Stop(f"expected exactly one Sony camera in Mass Storage or service mode, saw {len(found)}. Nothing sent.")
    kind, dev, text = found[0]
    session.say(f"Found {text}")
    if kind == "storage":
        driver = usb.open(dev)
        try:
            storage_check(driver, session)
            link = Link(driver, session)
            link.control(START)
            try:
                link.login(None)
            except Stop as exc:  # the camera may leave the bus mid-exchange; what counts is whether it comes back
                session.log("storage_login_ended", error=str(exc))
        finally:
            driver.close()
        for _ in range(30):
            time.sleep(0.5)
            devs = [d for d in usb.devices() if d[0] == "service"]
            if len(devs) == 1:
                dev = devs[0][1]
                break
        else:
            seen = ", ".join(d[2] for d in usb.devices()) or "none"
            raise Stop(f"camera did not come back in service mode within 15 s (visible: {seen})")
    return usb.open(dev)


def run_live(action: str, names: tuple[str, ...], fw_shown: str | None, *, usb: Any = None, runs_dir: Path = RUNS_DIR) -> int:
    if fw_shown != EXPECTED_FW:
        raise Stop(f"--live requires --firmware-shown {EXPECTED_FW}. Nothing sent.")
    keys, usb = load_keys(), usb or Usb()  # a missing file or library must show before any USB traffic
    print(FLASH_NOTICE, flush=True)
    session = Session("live", action, names, runs_dir)
    failure: BaseException | None = None
    try:
        driver = connect(usb, session)
        try:
            exchange(driver, session, action, names, keys)
        finally:
            driver.close()
    except BaseException as exc:  # noqa: BLE001 - recorded, then interrupts are passed on
        failure = exc
    status, error = session.outcome
    if failure is not None and error is None:
        status = "stopped" if status == "not_started" else "cleanup_failed"
        error = str(failure) if isinstance(failure, Stop) else f"{type(failure).__name__}: {failure}"
    code = session.finish(status, error)
    if failure is not None and not isinstance(failure, Exception):
        raise failure
    return code


def simulated_memory(*off: str) -> dict[int, bytes]:
    """RAM after start-up with the named corrections off, for the simulator. SYNTHETIC apart from the values themselves."""
    pokes = {o.pa: bytes([o.off if o.key in off else o.stock]) for o in ORDER}
    pokes[STATE["descriptor"][0]] += DESCRIPTOR[1:]  # the mxcm byte is the first one of its descriptor
    return {**pokes, STATE["record"][0]: RECORD}


def run_dry(action: str, names: tuple[str, ...]) -> int:
    sys.modules["all_overrides"] = sys.modules[__name__]  # the simulator must share these classes, also when this runs as __main__
    from sim_camera import SimCamera
    print("DRY RUN: simulated camera, no USB. All camera replies are SYNTHETIC.")
    print("The simulated memory holds no Sony firmware, so the firmware check only compares it with itself.")
    session = Session("dry-run", action, names)
    camera = SimCamera(bytes(AVCAM_END - AVCAM_START), load_keys(), pokes=simulated_memory(*(names if action == "restore" else ())))
    exchange(camera, session, action, names, camera.keys, {n: sha(camera.peek(*IDENTITY[n])) for n in IDENTITY})
    for e in session.events:
        if e["kind"] in ("control_out", "service_write_out"):
            print("  would send:", e["name"])
    return session.finish(*session.outcome)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for m in ("list", "dry-run", "live"):
        mode.add_argument(f"--{m}", action="store_true")
    ap.add_argument("--firmware-shown", metavar="VERSION")
    ap.add_argument("action", nargs="?", choices=("probe", "set", "restore"))
    ap.add_argument("names", nargs="*", metavar="NAME", help=", ".join(BY_KEY))
    args = ap.parse_intermixed_args()
    if unknown := [n for n in args.names if n not in BY_KEY]:
        ap.error(f"unknown name {', '.join(unknown)}; choose from {', '.join(BY_KEY)}")
    if args.action == "probe" and args.names:
        ap.error("probe always reads everything; give no names")
    if not args.list and args.action is None:
        ap.error("choose probe, set or restore")
    names = tuple(o.key for o in ORDER if not args.names or o.key in args.names)
    try:
        if args.list:
            print("\n".join(d[2] for d in Usb().devices()) or "No Sony USB devices found.")
            return 0
        return run_live(args.action, names, args.firmware_shown) if args.live else run_dry(args.action, names)
    except Stop as exc:
        print(f"STOPPED: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
