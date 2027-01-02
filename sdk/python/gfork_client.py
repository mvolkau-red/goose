# Stage 47C: Zero-dependency Python 3.10+ asyncio `0x474B` binary wire client (`sdk/python/gfork_client.py`).
# Supports both TCP and AF_UNIX domain sockets with exact `gfork_wire` framing.
from __future__ import annotations

import asyncio
import socket
import struct
from dataclasses import dataclass

WIRE_MAGIC = 0x474B
REQ_HDR = struct.Struct("<HBBIII")
RESP_HDR = struct.Struct("<HBBIQI")
MAX_WIRE_KEY = 65536
MAX_WIRE_VAL = 4259916

OP_PING = 1
OP_GET = 2
OP_SET = 3
OP_DEL = 4
OP_INCR = 6
OP_LSN = 7
OP_QUIT = 8
OP_AUTH = 16
OP_INFO = 17

ST_OK = 0
ST_NOT_FOUND = 1
ST_ERR = 2


@dataclass(slots=True)
class GforkResponse:
    status: int
    req_id: int
    lsn: int
    value: bytes


class GforkClient:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._req_id = 1
        self._lock = asyncio.Lock()

    @classmethod
    async def connect_tcp(cls, host: str, port: int) -> "GforkClient":
        r, w = await asyncio.open_connection(host, port)
        sock = w.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return cls(r, w)

    @classmethod
    async def connect_unix(cls, path: str) -> "GforkClient":
        if hasattr(asyncio, "open_unix_connection"):
            r, w = await asyncio.open_unix_connection(path)
            return cls(r, w)
        # Windows 10/11 AF_UNIX fallback via stdlib socket.AF_UNIX + asyncio loop
        if not hasattr(socket, "AF_UNIX"):
            raise NotImplementedError("AF_UNIX is not supported by this Python build")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_connect(s, path)
            r, w = await asyncio.open_connection(sock=s)
            return cls(r, w)
        except BaseException:
            s.close()
            raise

    async def call(self, op: int, key: bytes = b"", value: bytes = b"") -> GforkResponse:
        if len(key) > MAX_WIRE_KEY:
            raise ValueError(f"gfork_wire: key length {len(key)} exceeds max {MAX_WIRE_KEY}")
        if len(value) > MAX_WIRE_VAL:
            raise ValueError(f"gfork_wire: value length {len(value)} exceeds max {MAX_WIRE_VAL}")
        async with self._lock:
            rid = self._req_id
            self._req_id = (self._req_id + 1) & 0xFFFFFFFF
            hdr = REQ_HDR.pack(WIRE_MAGIC, op, 0, rid, len(key), len(value))
            self._writer.write(hdr + key + value)
            await self._writer.drain()

            rhdr = await self._reader.readexactly(RESP_HDR.size)
            magic, status, _flags, r_rid, lsn, vlen = RESP_HDR.unpack(rhdr)
            if magic != WIRE_MAGIC:
                raise IOError(f"gfork_wire: bad magic 0x{magic:04x}")
            if r_rid != rid:
                raise IOError(f"gfork_wire: mismatched req_id {r_rid} != {rid}")
            if vlen > MAX_WIRE_VAL:
                raise IOError(f"gfork_wire: value length {vlen} exceeds max")
            payload = await self._reader.readexactly(vlen) if vlen > 0 else b""
            return GforkResponse(status=status, req_id=r_rid, lsn=lsn, value=payload)

    async def ping(self) -> bytes:
        return (await self.call(OP_PING)).value

    async def set(self, key: str | bytes, value: str | bytes) -> GforkResponse:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        vb = value.encode("utf-8") if isinstance(value, str) else value
        return await self.call(OP_SET, kb, vb)

    async def get(self, key: str | bytes) -> bytes | None:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        r = await self.call(OP_GET, kb)
        if r.status == ST_OK:
            return r.value
        if r.status == ST_NOT_FOUND:
            return None
        raise IOError(f"gfork_wire: server error ({r.status}): {r.value.decode('utf-8', errors='replace')}")

    async def delete(self, key: str | bytes) -> GforkResponse:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        return await self.call(OP_DEL, kb)

    async def auth(self, token: str | bytes) -> GforkResponse:
        tb = token.encode("utf-8") if isinstance(token, str) else token
        return await self.call(OP_AUTH, tb)

    async def close(self) -> None:
        self._writer.close()
        await self._writer.wait_closed()

    async def __aenter__(self) -> "GforkClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()
