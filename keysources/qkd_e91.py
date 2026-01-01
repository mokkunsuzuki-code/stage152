# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from keysources.base import KeySource, KeyMaterial


class QKDE91KeySource(KeySource):
    """
    Stage152 runnable stub.
    Replace later with real Qiskit E91 source.
    """
    def __init__(self) -> None:
        self.name = "qkd_e91_stub"

    def provide(self, context: bytes) -> KeyMaterial:
        # stub raw key (simulate QKD output)
        raw = os.urandom(32)
        return KeyMaterial(key=raw, meta={"qber": None, "chsh": None})
