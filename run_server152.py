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

    # Server policy: supported algorithms (server side list)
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
