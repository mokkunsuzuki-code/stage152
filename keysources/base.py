# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class KeyMaterial:
    key: bytes
    meta: dict


class KeySource:
    name: str

    def provide(self, context: bytes) -> KeyMaterial:
        raise NotImplementedError
