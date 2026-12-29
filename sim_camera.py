"""SIMULATED ILCE-7RM3 for all_overrides.py, used by --dry-run. Every reply here is SYNTHETIC.

Memory starts as `image` (blank for --dry-run) plus `pokes`. Login replies are salted like the camera's (libsencore.so):
the reply carries ~(code + salt) in 16 bits, together with the salt.
"""
from __future__ import annotations

import hashlib
import itertools
import struct
from typing import Any

import all_overrides as R


class SimCamera:
    """Service-mode side. `faults` is a set of names, `salts` an iterable of 16-bit salts that repeats."""

    def __init__(self, image: bytes, keys: list[bytes], *, pokes: dict[int, bytes] | None = None, faults: tuple[str, ...] = (),
                 salts: Any = (0x1234, 0xFFFF, 0x0000, 0xFFFA)) -> None:
        self.mem, self.keys, self.faults, self.salts = bytearray(image), keys, set(faults), itertools.cycle(salts)
        self.queue: list[bytes] = []
        self.controls: list[str] = []
        self.requests: list[tuple[int, bytes]] = []
        self.writes: list[tuple[int, int, bytes]] = []
        self.round, self.authed, self.closed = 0, False, False
        self.log_reply = (1, bytes(R.LOG_SIZE))
        for pa, data in {R.STATE["gain_rec"][0]: R.STOCK["gain_rec"], **(pokes or {})}.items():
            self.poke(pa, data)
        self.start = bytes(self.mem)

    def poke(self, pa: int, data: bytes) -> None:
        self.mem[pa - R.AVCAM_START:pa - R.AVCAM_START + len(data)] = data

    def peek(self, pa: int, size: int) -> bytes:
        return bytes(self.mem[pa - R.AVCAM_START:pa - R.AVCAM_START + size])

    def job(self) -> None:
        """What the firmware does for the next still job: copy the option block."""
        self.poke(R.STATE["opt_copy"][0], self.peek(*R.STATE["opt_src"]))

    def control(self, request: int, value: int, index: int) -> None:
        name = R.CONTROL_NAMES[request, value, index]
        self.controls.append(name)
        key = name.split("_")[0].lower()
        if f"{key}_ctrl_c" in self.faults:
            raise KeyboardInterrupt
        if f"{key}_io_error" in self.faults:
            raise R.Stop("Simulated USB I/O error")
        if key == "start":
            self.round, self.authed = 0, False
            self.queue.clear()
        if f"no_{key}_stall" not in self.faults:  # the real camera has stalled every START and STOP so far
            raise R.PipeStall("Simulated LIBUSB_ERROR_PIPE (-9)")

    def _login_reply(self, code: int, data: bytes) -> None:
        salt = next(self.salts)
        self.queue.append(struct.pack(R.AUTH_FMT, ~(code + salt) & 0xFFFF, salt, data))

    def _login(self, packet: bytes) -> None:
        raw, _salt, data = struct.unpack(R.AUTH_FMT, packet)
        cmd = ~raw & 0xFFFF
        if cmd == 1:
            self._login_reply(2 if "legacy_login" in self.faults else 8, bytes([0xA0 + self.round]) * 512)
        elif cmd == 3:
            challenge = bytes([0xA0 + self.round]) * 512
            good = data[:33] == b"\x01" + hashlib.sha256(self._material(challenge)).digest()
            assert good, "simulated login: wrong answer"
            self.round += 1
            self._login_reply(5 if "verify_fails" in self.faults else 4, b"")
        elif cmd == 5:
            assert self.round == 3
            self._login_done()

    def _material(self, challenge: bytes) -> bytes:
        return challenge + self.keys[self.round]

    def _login_done(self) -> None:
        self.authed = not {"login_refused", "login_code_7"} & self.faults
        self._login_reply(7 if "login_code_7" in self.faults else 6, b"\0" if "login_refused" in self.faults else b"\1")

    def write(self, data: bytes) -> None:
        if not self.authed:
            assert len(data) == 516
            return self._login(data)
        size, function, seq, *flags = struct.unpack_from(R.HDR_FMT, data)
        body = data[R.HDR_SIZE:]
        assert len(body) == size and flags == [0, 0, 0, 0]
        self.requests.append((function, body))

        def reply(payload: bytes, response: int = 1, *, joined: bool = False) -> None:
            head = struct.pack(R.HDR_FMT, len(payload), function, seq + ("bad_sequence" in self.faults), 3, 0, 0, response)
            if joined:
                self.queue.append(head + payload)
            else:
                self.queue.append(head)
                self.queue.extend(payload[i:i + 512] for i in range(0, len(payload), 512))

        if function == R.FN_INFO:
            assert body == R.READ_LOG_BODY
            return reply(self.log_reply[1], self.log_reply[0], joined="joined_log" in self.faults)
        assert function == R.FN_MEMORY
        pa, count = struct.unpack_from("<II", body)
        if size == 8:
            return reply(self.peek(pa, count), 0 if "read_status_0" in self.faults and pa == R.STATE["opt_src"][0] else 1)
        nth = len(self.writes) + 1
        if f"ctrl_c_in_send_{nth}" in self.faults:
            raise KeyboardInterrupt
        self.writes.append((pa, count, body[8:]))
        if f"reject_{nth}" in self.faults:
            return reply(b"", 0x81)
        if f"lose_{nth}" not in self.faults:
            self.poke(pa, body[8:])
        if f"neighbor_{nth}" in self.faults:
            block = next(v[0] for v in (R.STATE["opt_src"], R.STATE["pga_window"]) if v[0] <= pa < v[0] + 8)
            self.poke(block + 7, b"\1")
        if f"other_block_{nth}" in self.faults:  # only the final check can see this
            self.poke(R.STATE["pga_window"][0] + 1, b"\1")
        if f"silent_{nth}" in self.faults:
            return None
        return reply(b"")

    def read(self, length: int) -> bytes:
        if "ctrl_c_while_reading" in self.faults and len(self.requests) > 4:
            raise KeyboardInterrupt
        if "ctrl_c_after_write" in self.faults and self.writes:
            raise KeyboardInterrupt
        if not self.queue:
            return b""
        packet = self.queue.pop(0)
        assert len(packet) <= length, "simulated USB overflow"
        return packet

    def clear_halt(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True
        if "close_error" in self.faults:
            raise OSError("Simulated close error")
        if "close_ctrl_c" in self.faults:
            raise KeyboardInterrupt


class SimStorage(SimCamera):
    """The same camera while it still shows up as Mass Storage."""

    product = b"DSC"

    def _material(self, challenge: bytes) -> bytes:
        return challenge[:4]

    def _login_done(self) -> None:
        self._login_reply(6, b"\1")
        self.switched = "never_switches" not in self.faults

    switched = False
    not_ready = 1

    def write(self, data: bytes) -> None:
        if len(data) != 31:
            return super().write(data)
        sig, tag, length, _flags, _lun, _n, cdb = struct.unpack("<4sIIBBB16s", data)
        assert sig == b"USBC"
        status = 0
        if cdb[0] == 0x00:
            status, self.not_ready = self.not_ready, 0
        elif cdb[0] == 0x03:
            self.queue.append(bytes(18))
        elif cdb[0] == 0x12:
            self.queue.append((b"\0\x80\2\2\x1f\0\0\0" + b"Sony".ljust(8) + self.product.ljust(16) + b"1.00")[:length])
        else:
            raise AssertionError(f"unexpected SCSI opcode {cdb[0]:#x}")
        self.queue.append(struct.pack("<4sIIB", b"USBS", tag, 0, status))


class SimUsb:
    """Stands in for all_overrides.Usb: a Mass Storage device that turns into a service device after its login."""

    def __init__(self, camera: SimCamera, storage: SimStorage | None = None, *, extra: int = 0) -> None:
        self.camera, self.storage, self.extra = camera, storage, extra

    def devices(self) -> list[tuple[str, Any, str]]:
        kind, dev = ("storage", self.storage) if self.storage and not self.storage.switched else ("service", self.camera)
        return [(kind, dev, f"simulated {kind} device")] * (1 + self.extra)

    def open(self, dev: Any) -> Any:
        return dev
