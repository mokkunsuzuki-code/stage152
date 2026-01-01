# MIT License © 2025 Motohiro Suzuki
"""
Stage152: Protocol Core
- Orchestrates handshake and session
- Owns SessionState (aead_encrypt/decrypt guaranteed)
"""

from __future__ import annotations

from dataclasses import dataclass

from protocol.errors import HandshakeError, ProtocolError
from crypto.algorithms import AlgorithmSuite
from crypto.aead import AEAD, get_aead
from transport.message_frame import MessageFrame, FT_HANDSHAKE, FT_APP_DATA
from protocol.handshake import (
    ClientHello,
    ServerHello,
    client_build_hello,
    server_process_hello,
    verify_server_hello,
    derive_session_key,
    build_keysource,
)


@dataclass(frozen=True)
class ProtocolConfig:
    suite: AlgorithmSuite
    key_len: int = 32
    aead_nonce_len: int = 12
    rekey_after: int = 1000


class SessionState:
    def __init__(self, aead: AEAD, session_key: bytes) -> None:
        self.session_id: int = int.from_bytes(session_key[:8], "big", signed=False)
        self.epoch: int = 1
        self._seq: int = 0
        self._aead = aead
        self._key = session_key

    def next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def aead_encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        return self._aead.encrypt(self._key, self.epoch, self._seq, plaintext, aad)

    def aead_decrypt(self, ciphertext: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(self._key, self.epoch, self._seq, ciphertext, aad)


class ProtocolCore:
    def __init__(self, cfg: ProtocolConfig) -> None:
        self.cfg = cfg
        self.session: SessionState | None = None
        self._selected_sig: str | None = None
        self._selected_kem: str | None = None
        self._selected_aead: str | None = None

    async def client_handshake(self, io) -> None:
        # choose local preference: first supported sig from config list
        if not self.cfg.suite.supported_sigs:
            raise HandshakeError("client suite has empty supported_sigs")
        preferred_sig = self.cfg.suite.supported_sigs[0]

        ch, _sig_backend, _kp, ch_no_sig = client_build_hello(self.cfg.suite, preferred_sig)
        await io.write_frame(
            MessageFrame(
                frame_type=FT_HANDSHAKE,
                flags=0,
                session_id=0,
                epoch=0,
                seq=1,
                payload=ch.encode(),
            )
        )

        resp = await io.read_frame()
        if resp is None or resp.frame_type != FT_HANDSHAKE:
            raise HandshakeError("no server hello")

        sh = ServerHello.decode(resp.payload)

        # verify server hello using selected_sig from server
        self._selected_sig = sh.selected_sig
        self._selected_kem = sh.selected_kem
        self._selected_aead = sh.selected_aead

        sig_for_verify = __import__("crypto.sig", fromlist=["get_sig_backend"]).get_sig_backend(sh.selected_sig)
        verify_server_hello(sig_for_verify, ch_no_sig, sh)

        # derive session key
        ks = build_keysource(sh.selected_kem)
        transcript_bytes = ch_no_sig + sh.encode_no_sig()
        session_key = derive_session_key(ks, transcript_bytes, self.cfg.key_len)

        aead = get_aead(sh.selected_aead, nonce_len=self.cfg.aead_nonce_len)
        self.session = SessionState(aead=aead, session_key=session_key)

    async def server_handshake(self, io) -> None:
        req = await io.read_frame()
        if req is None or req.frame_type != FT_HANDSHAKE:
            raise HandshakeError("no client hello")

        ch = ClientHello.decode(req.payload)
        sh, ch_no_sig, selected_sig, selected_kem, selected_aead = server_process_hello(
            ch, self.cfg.suite
        )
        self._selected_sig = selected_sig
        self._selected_kem = selected_kem
        self._selected_aead = selected_aead

        await io.write_frame(
            MessageFrame(
                frame_type=FT_HANDSHAKE,
                flags=0,
                session_id=0,
                epoch=0,
                seq=1,
                payload=sh.encode(),
            )
        )

        ks = build_keysource(selected_kem)
        transcript_bytes = ch_no_sig + sh.encode_no_sig()
        session_key = derive_session_key(ks, transcript_bytes, self.cfg.key_len)

        aead = get_aead(selected_aead, nonce_len=self.cfg.aead_nonce_len)
        self.session = SessionState(aead=aead, session_key=session_key)

    async def on_inbound_frame(self, io, frame: MessageFrame) -> None:
        if self.session is None:
            raise ProtocolError("session not established")

        if frame.frame_type == FT_APP_DATA:
            pt = self.session.aead_decrypt(frame.payload, aad=b"app")
            print(f"[app] recv: {pt!r}")

            # echo back
            ct = self.session.aead_encrypt(pt, aad=b"app")
            out = MessageFrame(
                frame_type=FT_APP_DATA,
                flags=0,
                session_id=self.session.session_id,
                epoch=self.session.epoch,
                seq=self.session.next_seq(),
                payload=ct,
            )
            await io.write_frame(out)
            return

        raise ProtocolError(f"unknown frame_type: {frame.frame_type}")

    async def fail_close(self, io, reason: str = "fail") -> None:
        # Stage152 minimal: just close transport politely.
        try:
            await io.close()
        except Exception:
            pass
