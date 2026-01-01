# MIT License © 2025 Motohiro Suzuki
# Stage152 — QSP Algorithm Agility (Sig / KEM / AEAD)

Stage152 introduces **Algorithm Agility** into QSP:
- client advertises supported algorithms
- server selects a compatible suite
- handshake transcript (TBS) is fixed and canonical
- session key derivation is normalized via HKDF
- SessionState exposes `aead_encrypt` / `aead_decrypt`

> This is a research-grade architecture milestone (swap-friendly but boundary-stable).

## Files
- `protocol/handshake.py`: negotiation + handshake transcript
- `protocol/transcript.py`: canonical TBS builders
- `crypto/algorithms.py`: AlgorithmSuite model
- `crypto/sig.py`: signature abstraction (ed25519 + stub PQC)
- `crypto/kem.py`: KEM abstraction (stub)
- `crypto/aead.py`: AEAD abstraction (AES-GCM if available, otherwise fallback)
- `keysources/*`: IKM providers (hybrid includes KEM + QKD stub)
- `transport/*`: minimal framed async transport

## Run
Terminal 1:
```bash
cd stage152
python3 run_server152.py
Terminal 2:

bash
コードをコピーする
cd stage152
python3 run_client152.py
Expected:

Both sides print handshake OK

Client sends app data and receives echo

License
MIT License — see LICENSE.

python
コードをコピーする

---

## `run_server152.py`
```python
# MIT License © 2025 Motohiro Suzuki
"""
Stage152 server runner
"""

from __future__ import annotations

import asyncio

from api.qsp_server_async import run_server, ServerConfig
from protocol.session import ProtocolConfig
from crypto.algorithms import AlgorithmSuite


def main() -> None:
    server_cfg = ServerConfig(host="127.0.0.1", port=5151)

    # Server policy: prefer PQC (stub names), but allow ed25519 for demo.
    suite = AlgorithmSuite(
        supported_sigs=["sphincs+", "dilithium", "ed25519"],
        supported_kems=["pqc_kem_stub"],
        supported_aeads=["aesgcm"],
    )

    proto_cfg = ProtocolConfig(
        suite=suite,
        key_len=32,
        aead_nonce_len=12,
        rekey_after=1000,
    )

    asyncio.run(run_server(server_cfg, proto_cfg))


if __name__ == "__main__":
    main()