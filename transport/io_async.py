# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
from transport.message_frame import MessageFrame


class AsyncFrameIO:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    async def read_frame(self) -> MessageFrame | None:
        # Read fixed header first
        try:
            header = await self.reader.readexactly(MessageFrame.header_len())
        except asyncio.IncompleteReadError:
            return None

        # Parse payload length from header tail
        payload_len = int.from_bytes(header[-4:], "big")
        try:
            payload = await self.reader.readexactly(payload_len)
        except asyncio.IncompleteReadError:
            return None

        return MessageFrame.decode(header + payload)

    async def write_frame(self, frame: MessageFrame) -> None:
        self.writer.write(frame.encode())
        await self.writer.drain()

    async def close(self) -> None:
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass
