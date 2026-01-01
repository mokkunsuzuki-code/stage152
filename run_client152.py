# MIT License © 2025 Motohiro Suzuki
"""
Stage152 client runner
"""

from __future__ import annotations

import asyncio

from api.qsp_client_async import run_client, ClientConfig
from protocol.session import ProtocolConfig
from crypto.algorithms import AlgorithmSuite


def main() -> None:
    client_cfg = ClientConfig(host="127.0.0.1", port=5151)

    # Client offers multiple options. Server will pick the first intersection.
    suite = AlgorithmSuite(
        supported_sigs=["ed25519", "dilithium", "sphincs+"],
        supported_kems=["pqc_kem_stub"],
        supported_aeads=["aesgcm"],
    )

    proto_cfg = ProtocolConfig(
        suite=suite,
        key_len=32,
        aead_nonce_len=12,
        rekey_after=1000,
    )

    asyncio.run(run_client(client_cfg, proto_cfg))


if __name__ == "__main__":
    main()
