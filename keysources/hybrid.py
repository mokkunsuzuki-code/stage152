# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import hashlib

from keysources.base import KeySource, KeyMaterial
from keysources.pqc_kem import PQCKemKeySource
from keysources.qkd_e91 import QKDE91KeySource


class HybridKeySource(KeySource):
    """
    Hybrid IKM provider:
    IKM = SHA256( QKD_key || KEM_shared_secret || context )
    This normalizes inputs regardless of KEM implementation details.
    """
    def __init__(self, kem_alg: str = "pqc_kem_stub") -> None:
        self.name = "hybrid"
        self.kem = PQCKemKeySource(kem_alg=kem_alg)
        self.qkd = QKDE91KeySource()

    def provide(self, context: bytes) -> KeyMaterial:
        q = self.qkd.provide(context).key
        k = self.kem.provide(context).key
        ikm = hashlib.sha256(q + k + context).digest()
        return KeyMaterial(
            key=ikm,
            meta={"kem_alg": self.kem.kem_alg, "qkd": "stub"},
        )
