# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass


FT_HANDSHAKE = 1
FT_APP_DATA = 2


def _u8(x: int) -> bytes:
    return int(x).to_bytes(1, "big")


def _u32(x: int) -> bytes:
    return int(x).to_bytes(4, "big")


def _u64(x: int) -> bytes:
    return int(x).to_bytes(8, "big")


@dataclass
class MessageFrame:
    frame_type: int
    flags: int
    session_id: int
    epoch: int
    seq: int
    payload: bytes

    def encode(self) -> bytes:
        p = bytes(self.payload)
        header = (
            b"QSPF"
            + _u8(self.frame_type)
            + _u8(self.flags)
            + _u64(self.session_id)
            + _u32(self.epoch)
            + _u32(self.seq)
            + _u32(len(p))
        )
        return header + p

    @staticmethod
    def decode(b: bytes) -> "MessageFrame":
        if len(b) < 4 + 1 + 1 + 8 + 4 + 4 + 4:
            raise ValueError("frame too short")
        if b[:4] != b"QSPF":
            raise ValueError("bad magic")

        off = 4
        frame_type = b[off]; off += 1
        flags = b[off]; off += 1
        session_id = int.from_bytes(b[off:off+8], "big"); off += 8
        epoch = int.from_bytes(b[off:off+4], "big"); off += 4
        seq = int.from_bytes(b[off:off+4], "big"); off += 4
        n = int.from_bytes(b[off:off+4], "big"); off += 4

        if off + n != len(b):
            raise ValueError("bad length")
        payload = b[off:off+n]
        return MessageFrame(frame_type, flags, session_id, epoch, seq, payload)

    @staticmethod
    def header_len() -> int:
        return 4 + 1 + 1 + 8 + 4 + 4 + 4
