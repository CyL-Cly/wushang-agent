"""Exercise the actual WSS process policy against a disposable child, as a desktop user."""
import asyncio
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import uuid

from websockets.legacy.server import serve
from reconnect import make_tls
from wushang_pb2 import Frame, TERMINATE, INSTALL_QWENWORK


async def exercise(binary, work):
    sessions = asyncio.Queue()

    async def accept(ws):
        await sessions.put(ws)
        await ws.wait_closed()

    async def send(ws, **fields):
        await ws.send(Frame(**fields).SerializeToString())

    async def receive(ws, kind):
        while True:
            frame = Frame.FromString(await ws.recv())
            if frame.HasField(kind):
                return getattr(frame, kind)

    async with serve(accept, "127.0.0.1", 0, ssl=make_tls(work),
                     subprotocols=["wushang-v2"], max_size=2 << 20) as server:
        port = server.sockets[0].getsockname()[1]
        (work / "device.token").write_text(secrets.token_hex(32), encoding="ascii")
        (work / "config.toml").write_text(
            f'host="127.0.0.1"\nport={port}\nca="test.pem"\nauto_update=false\n'
            'processes=["legacy-only"]\nservices=["legacy-only"]\n',
            encoding="ascii")
        # A disposable Windows system-directory process exercises the old path filter.
        command = [sys.executable, "-c", "import time; time.sleep(90)"]
        if os.name == "nt":
            command = [Path(os.environ["SystemRoot"]) / "System32" / "ping.exe", "-n", "90", "127.0.0.1"]
        child = await asyncio.create_subprocess_exec(*command, stdout=subprocess.DEVNULL)
        agent = None
        try:
            agent = await asyncio.create_subprocess_exec(binary, "run", cwd=work)
            for step, enabled in enumerate((False, True, False, True)):
                if step:
                    subprocess.run([binary, "setup", "config.toml"], cwd=work, input=b"F\nQ\n",
                                   stdout=subprocess.PIPE, timeout=5, check=True)
                ws = await sessions.get()
                hello = await receive(ws, "hello")
                assert hello.management == enabled and "update-check-v1" in hello.capabilities
                session = str(uuid.uuid4())
                await send(ws, welcome=dict(version=2, session=session))
                if os.name == "nt":
                    assert "install-qwenwork-v1" in hello.capabilities
                # Never request an authorized install in this test.
                await send(ws, action=dict(id=str(uuid.uuid4()), session=session,
                                           key="invalid" if enabled else "", action=INSTALL_QWENWORK))
                assert (await receive(ws, "result")).status == "denied"
                if step < 2:
                    request = uuid.uuid4().hex
                    await send(ws, update_check=dict(id=request))
                    reply = await receive(ws, "update_check_result")
                    assert reply.id == request and reply.status == ("disabled" if not step else "busy")
                # Inspect live SCM permissions without modifying any installed services.
                topics = ["processes", "services", "startup"] if os.name == "nt" else ["processes"]
                await send(ws, subscription=dict(topics=topics, seconds=1))
                targets = {}
                pending = set(topics)
                granted = set()
                while pending:
                    snapshot = await receive(ws, "snapshot")
                    if snapshot.topic not in pending:
                        continue
                    for row in snapshot.rows:
                        if snapshot.topic != "processes":
                            if row.allowed:
                                assert row.labels["source"] == "SCM"
                                granted.add(snapshot.topic)
                            continue
                        pid = int(row.metrics["pid"])
                        if pid in (child.pid, agent.pid):
                            targets[pid] = row
                    if not snapshot.more:
                        pending.remove(snapshot.topic)
                assert granted == (set(topics[1:]) if enabled else set()), granted
                assert not targets[agent.pid].allowed
                target = targets[child.pid]
                assert list(target.allowed) == ([TERMINATE] if enabled else [])
                if step == 1:
                    continue  # Verify that disabling removes a previously granted action.
                assert child.returncode is None
                await send(ws, action=dict(id=str(uuid.uuid4()), session=session,
                                           key=target.key, action=TERMINATE))
                result = await receive(ws, "result")
                assert result.status == ("ok" if enabled else "denied"), result.status
            await asyncio.wait_for(child.wait(), 5)
        finally:
            for proc in (agent, child):
                if proc and proc.returncode is None:
                    proc.kill()
                    await proc.wait()


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    signatures = Path(__file__).resolve().parents[1] / ".signature"
    signatures.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=signatures) as directory:
        asyncio.run(asyncio.wait_for(exercise(Path(sys.argv[1]).resolve(), Path(directory)), 60))
    print("OK: read-only, enable, revoke and terminate a disposable process")
