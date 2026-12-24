"""Local WSS regression test. Requires websockets 10-13 and the OpenSSL CLI."""

import asyncio
from http import HTTPStatus
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

from websockets.legacy.server import serve


def make_tls(work):
    cert, key = work / "test.pem", work / "test.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
         "-days", "1", "-keyout", key, "-out", cert],
        check=True, stderr=subprocess.PIPE,
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    return tls


async def exercise(binary, work):
    tls = make_tls(work)
    token = secrets.token_hex(32)
    (work / "device.token").write_text(token, encoding="ascii")
    done = asyncio.get_running_loop().create_future()
    sessions = 0
    rejected_legacy = False
    rejected_upgrade = False

    async def require_upgrade_once(path, headers):
        nonlocal rejected_upgrade
        if not rejected_upgrade:
            rejected_upgrade = True
            return HTTPStatus.UPGRADE_REQUIRED, [("Content-Type", "application/json")], b'{"error":"agent_security_update_required"}'
        return None

    async def gateway(ws):
        nonlocal sessions, rejected_legacy
        try:
            assert ws.path == "/api/v2/agent/connect"
            assert ws.subprotocol == "wushang-v3"
            assert ws.request_headers["Authorization"] == "Device " + token
            assert ws.request_headers["X-Wushang-Agent-Release"].startswith("3/")
            hello = await ws.recv()
            assert isinstance(hello, bytes) and hello.startswith(b"\x0a")
            if not rejected_legacy:
                # Even on the newer subprotocol an old Welcome must not admit
                # the Agent or cause any telemetry to be emitted.
                rejected_legacy = True
                await ws.send(b"\x12\x24\x08\x02\x12\x20" + b"a" * 32)
                await asyncio.wait_for(ws.wait_closed(), 5)
                return
            sessions += 1
            # Frame.Welcome(version=3, session=32 hex characters).
            await ws.send(b"\x12\x24\x08\x03\x12\x20" + f"{sessions:032x}".encode())
            while True:
                packet = await ws.recv()
                assert isinstance(packet, bytes)
                if packet.startswith(b"\x22"):  # Frame.state
                    break
            if sessions == 4:
                done.set_result(True)
            else:
                ws.transport.abort()
        except Exception as error:
            if not done.done():
                done.set_exception(error)

    async with serve(gateway, "127.0.0.1", 0, ssl=tls, subprotocols=["wushang-v3"], process_request=require_upgrade_once) as server:
        port = server.sockets[0].getsockname()[1]
        (work / "config.toml").write_text(
            f'auto_update=false\nhost="127.0.0.1"\nport={port}\nca="test.pem"\n', encoding="ascii")
        proc = await asyncio.create_subprocess_exec(binary, "run", cwd=work, stderr=asyncio.subprocess.PIPE)
        try:
            await asyncio.wait_for(done, 30)
            assert rejected_upgrade and rejected_legacy
            print("OK: handled upgrade-required response, rejected legacy Welcome and recovered after three TLS disconnects")
        finally:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 5)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
            stderr = (await proc.stderr.read()).decode(errors="replace")
            assert "Dashboard requires a security update" in stderr, stderr


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    signatures = Path(__file__).resolve().parents[1] / ".signature"
    signatures.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=signatures) as directory:
        asyncio.run(exercise(Path(sys.argv[1]).resolve(), Path(directory)))
