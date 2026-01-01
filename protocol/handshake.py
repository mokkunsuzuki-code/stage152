# MIT License © 2025 Motohiro Suzuki
"""
Stage152: protocol.handshake
- Algorithm negotiation (Sig/KEM/AEAD)
- Transcript (TBS) fixed via protocol.transcript
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from protocol.errors import HandshakeError
from protocol import transcript as tbs

from crypto.algorithms import AlgorithmSuite, select_first_match
from crypto.sig import SigBackend, SigKeyPair, get_sig_backend
from crypto.kdf import hkdf_sha256

from keysources.base import KeySource
from keysources.hybrid import HybridKeySource


def _u16(x: int) -> bytes:
    return int(x).to_bytes(2, "big")


def _u32(x: int) -> bytes:
    return int(x).to_bytes(4, "big")


def _read_u16(b: bytes, off: int) -> tuple[int, int]:
    if off + 2 > len(b):
        raise HandshakeError("decode u16 overflow")
    return int.from_bytes(b[off : off + 2], "big"), off + 2


def _read_u32(b: bytes, off: int) -> tuple[int, int]:
    if off + 4 > len(b):
        raise HandshakeError("decode u32 overflow")
    return int.from_bytes(b[off : off + 4], "big"), off + 4


def _enc_blob(x: bytes) -> bytes:
    x = bytes(x)
    return _u32(len(x)) + x


def _dec_blob(b: bytes, off: int) -> tuple[bytes, int]:
    n, off = _read_u32(b, off)
    if off + n > len(b):
        raise HandshakeError("decode blob overflow")
    return b[off : off + n], off + n


def _enc_str(s: str) -> bytes:
    sb = s.encode("utf-8")
    return _u16(len(sb)) + sb


def _dec_str(b: bytes, off: int) -> tuple[str, int]:
    n, off = _read_u16(b, off)
    if off + n > len(b):
        raise HandshakeError("decode str overflow")
    return b[off : off + n].decode("utf-8"), off + n


def _enc_str_list(xs: list[str]) -> bytes:
    out = _u16(len(xs))
    for s in xs:
        out += _enc_str(s)
    return out


def _dec_str_list(b: bytes, off: int) -> tuple[list[str], int]:
    cnt, off = _read_u16(b, off)
    xs: list[str] = []
    for _ in range(cnt):
        s, off = _dec_str(b, off)
        xs.append(s)
    return xs, off


@dataclass(frozen=True)
class ClientHello:
    client_nonce: bytes
    supported_sigs: list[str]
    supported_kems: list[str]
    supported_aeads: list[str]
    client_sig_pk: bytes
    signature: bytes

    def encode_no_sig(self) -> bytes:
        return (
            b"CHLO"
            + _enc_blob(self.client_nonce)
            + _enc_str_list(self.supported_sigs)
            + _enc_str_list(self.supported_kems)
            + _enc_str_list(self.supported_aeads)
            + _enc_blob(self.client_sig_pk)
        )

    def encode(self) -> bytes:
        return self.encode_no_sig() + _enc_blob(self.signature)

    @staticmethod
    def decode(b: bytes) -> "ClientHello":
        if not b.startswith(b"CHLO"):
            raise HandshakeError("bad clienthello magic")
        off = 4
        client_nonce, off = _dec_blob(b, off)
        supported_sigs, off = _dec_str_list(b, off)
        supported_kems, off = _dec_str_list(b, off)
        supported_aeads, off = _dec_str_list(b, off)
        client_sig_pk, off = _dec_blob(b, off)
        signature, off = _dec_blob(b, off)
        if off != len(b):
            raise HandshakeError("clienthello trailing bytes")
        return ClientHello(
            client_nonce=client_nonce,
            supported_sigs=supported_sigs,
            supported_kems=supported_kems,
            supported_aeads=supported_aeads,
            client_sig_pk=client_sig_pk,
            signature=signature,
        )


@dataclass(frozen=True)
class ServerHello:
    server_nonce: bytes
    selected_sig: str
    selected_kem: str
    selected_aead: str
    server_sig_pk: bytes
    signature: bytes

    def encode_no_sig(self) -> bytes:
        return (
            b"SHLO"
            + _enc_blob(self.server_nonce)
            + _enc_str(self.selected_sig)
            + _enc_str(self.selected_kem)
            + _enc_str(self.selected_aead)
            + _enc_blob(self.server_sig_pk)
        )

    def encode(self) -> bytes:
        return self.encode_no_sig() + _enc_blob(self.signature)

    @staticmethod
    def decode(b: bytes) -> "ServerHello":
        if not b.startswith(b"SHLO"):
            raise HandshakeError("bad serverhello magic")
        off = 4
        server_nonce, off = _dec_blob(b, off)
        selected_sig, off = _dec_str(b, off)
        selected_kem, off = _dec_str(b, off)
        selected_aead, off = _dec_str(b, off)
        server_sig_pk, off = _dec_blob(b, off)
        signature, off = _dec_blob(b, off)
        if off != len(b):
            raise HandshakeError("serverhello trailing bytes")
        return ServerHello(
            server_nonce=server_nonce,
            selected_sig=selected_sig,
            selected_kem=selected_kem,
            selected_aead=selected_aead,
            server_sig_pk=server_sig_pk,
            signature=signature,
        )


def make_nonce(n: int = 32) -> bytes:
    return os.urandom(n)


def sign_client_hello(sig: SigBackend, kp: SigKeyPair, ch: ClientHello) -> bytes:
    body = tbs.handshake_tbs(
        client_nonce=ch.client_nonce,
        supported_sigs=ch.supported_sigs,
        supported_kems=ch.supported_kems,
        supported_aeads=ch.supported_aeads,
        client_sig_pk=ch.client_sig_pk,
    )
    return sig.sign(kp.secret_key, body)


def verify_client_hello(sig: SigBackend, ch: ClientHello) -> None:
    body = tbs.handshake_tbs(
        client_nonce=ch.client_nonce,
        supported_sigs=ch.supported_sigs,
        supported_kems=ch.supported_kems,
        supported_aeads=ch.supported_aeads,
        client_sig_pk=ch.client_sig_pk,
    )
    if not sig.verify(ch.client_sig_pk, body, ch.signature):
        raise HandshakeError("client signature verify failed")


def sign_server_hello(
    sig: SigBackend,
    kp: SigKeyPair,
    client_hello_no_sig: bytes,
    sh: ServerHello,
) -> bytes:
    body = tbs.handshake_ack_tbs(
        client_hello_no_sig=client_hello_no_sig,
        server_nonce=sh.server_nonce,
        selected_sig=sh.selected_sig,
        selected_kem=sh.selected_kem,
        selected_aead=sh.selected_aead,
        server_sig_pk=sh.server_sig_pk,
    )
    return sig.sign(kp.secret_key, body)


def verify_server_hello(
    sig: SigBackend,
    client_hello_no_sig: bytes,
    sh: ServerHello,
) -> None:
    body = tbs.handshake_ack_tbs(
        client_hello_no_sig=client_hello_no_sig,
        server_nonce=sh.server_nonce,
        selected_sig=sh.selected_sig,
        selected_kem=sh.selected_kem,
        selected_aead=sh.selected_aead,
        server_sig_pk=sh.server_sig_pk,
    )
    if not sig.verify(sh.server_sig_pk, body, sh.signature):
        raise HandshakeError("server signature verify failed")


def derive_session_key(
    ks: KeySource,
    transcript_bytes: bytes,
    key_len: int,
) -> bytes:
    # Normalize IKM strictly to bytes.
    ikm = ks.provide(transcript_bytes).key
    if not isinstance(ikm, (bytes, bytearray)):
        raise HandshakeError("KeySource returned non-bytes key")
    ikm = bytes(ikm)

    return hkdf_sha256(
        ikm=ikm,
        salt=b"QSP152-SESSION",
        info=transcript_bytes,
        length=key_len,
    )


def client_build_hello(suite: AlgorithmSuite, sig_alg: str) -> tuple[ClientHello, SigBackend, SigKeyPair, bytes]:
    sig = get_sig_backend(sig_alg)
    kp = sig.keypair()

    ch = ClientHello(
        client_nonce=make_nonce(32),
        supported_sigs=suite.supported_sigs,
        supported_kems=suite.supported_kems,
        supported_aeads=suite.supported_aeads,
        client_sig_pk=kp.public_key,
        signature=b"",
    )
    sig_bytes = sign_client_hello(sig, kp, ch)
    ch = ClientHello(
        client_nonce=ch.client_nonce,
        supported_sigs=ch.supported_sigs,
        supported_kems=ch.supported_kems,
        supported_aeads=ch.supported_aeads,
        client_sig_pk=ch.client_sig_pk,
        signature=sig_bytes,
    )
    ch_no_sig = ch.encode_no_sig()
    return ch, sig, kp, ch_no_sig


def server_process_hello(
    ch: ClientHello,
    server_suite: AlgorithmSuite,
) -> tuple[ServerHello, bytes, str, str, str]:
    # Choose algorithms by first intersection.
    selected_sig = select_first_match(ch.supported_sigs, server_suite.supported_sigs)
    selected_kem = select_first_match(ch.supported_kems, server_suite.supported_kems)
    selected_aead = select_first_match(ch.supported_aeads, server_suite.supported_aeads)

    if selected_sig is None or selected_kem is None or selected_aead is None:
        raise HandshakeError("no compatible algorithm suite")

    # Verify client signature using selected_sig backend.
    sig = get_sig_backend(selected_sig)
    verify_client_hello(sig, ch)

    # Server keypair for selected_sig
    skp = sig.keypair()

    sh = ServerHello(
        server_nonce=make_nonce(32),
        selected_sig=selected_sig,
        selected_kem=selected_kem,
        selected_aead=selected_aead,
        server_sig_pk=skp.public_key,
        signature=b"",
    )
    ch_no_sig = ch.encode_no_sig()
    sh_sig = sign_server_hello(sig, skp, ch_no_sig, sh)
    sh = ServerHello(
        server_nonce=sh.server_nonce,
        selected_sig=sh.selected_sig,
        selected_kem=sh.selected_kem,
        selected_aead=sh.selected_aead,
        server_sig_pk=sh.server_sig_pk,
        signature=sh_sig,
    )
    return sh, ch_no_sig, selected_sig, selected_kem, selected_aead


def build_keysource(selected_kem: str) -> KeySource:
    # Stage152: keep KeySource swap-friendly. Hybrid includes KEM+QKD stubs.
    # selected_kem influences which KEM provider is used inside hybrid.
    return HybridKeySource(kem_alg=selected_kem)
