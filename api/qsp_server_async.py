# MIT License © 2025 Motohiro Suzuki
"""
Stage152: Async QSP server (I/O layer)
- Owns network I/O
- Calls protocol core (transport-agnostic)
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from transport.io_async import AsyncFrameIO
from protocol.session import ProtocolCore, ProtocolConfig


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 5151


async def _handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cfg: ProtocolConfig,
) -> None:
    io = AsyncFrameIO(reader, writer)
    core = ProtocolCore(cfg)

    try:
        # 1) handshake
        await core.server_handshake(io)
        print("[server] handshake OK")

        # 2) application loop (echo demo)
        while True:
            frame = await io.read_frame()
            if frame is None:
                return
            await core.on_inbound_frame(io, frame)

    except Exception as e:
        # fail-safe close
        try:
            await core.fail_close(io, reason=f"server_exception:{type(e).__name__}")
        except Exception:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def run_server(server_cfg: ServerConfig, proto_cfg: ProtocolConfig) -> None:
    server = await asyncio.start_server(
        lambda r, w: _handle_client(r, w, proto_cfg),
        host=server_cfg.host,
        port=server_cfg.port,
    )
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    print(f"[server] listening on {addrs}")

    async with server:
        await server.serve_forever()
