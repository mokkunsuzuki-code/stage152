# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from keysources.base import KeySource, KeyMaterial
from crypto.kem import get_kem_backend


class PQCKemKeySource(KeySource):
    def __init__(self, kem_alg: str = "pqc_kem_stub") -> None:
        self.name = "pqc_kem"
        self.kem_alg = kem_alg

    def provide(self, context: bytes) -> KeyMaterial:
        kem = get_kem_backend(self.kem_alg)
        r = kem.encapsulate()
        return KeyMaterial(
            key=r.shared_secret,
            meta={"kem_alg": self.kem_alg, "encapsulated_len": len(r.encapsulated)},
        )
