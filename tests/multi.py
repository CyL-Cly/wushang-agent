"""Loopback HTTPS pairing, concurrent WSS sessions, live edits and menu state."""
import asyncio
import os
from pathlib import Path
import secrets
import subprocess
import shutil
import sys
import tempfile
import tomllib
from contextlib import AsyncExitStack

from websockets.exceptions import ConnectionClosed
from websockets.legacy.server import serve

from reconnect import make_tls


async def check_pair_command(binary, work, tls):
    cfg = work / "config.toml"
    credential = work / "device.token"
    previous = secrets.token_hex(32)
    credential.write_text(previous, encoding="ascii")
    command = [binary, "pair", cfg]
    if os.name == "nt":
        # Exercise the Windows PowerShell 5.1 installer pipeline.
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                   "$code = [Console]::ReadLine(); "
                   "$code | & .\\wushang-agent.exe pair .\\config.toml; exit $LASTEXITCODE"]

    async def check(status, body, expected, trust=True):
        code = secrets.token_hex(32)

        async def handle(reader, writer):
            if not trust:
                # The client rejects this certificate before sending HTTP.
                writer.close()
                return
            request = await reader.readuntil(b"\r\n\r\n")
            assert request.startswith(b"POST /api/v2/agent/pair ")
            assert ("X-Pairing-Code: " + code).encode() in request
            writer.write(f"HTTP/1.1 {status} Test\r\nContent-Length: {len(body)}\r\n"
                         f"Connection: close\r\n\r\n{body}".encode())
            await writer.drain()
            writer.close()

        async with await asyncio.start_server(handle, "127.0.0.1", 0, ssl=tls) as panel:
            port = panel.sockets[0].getsockname()[1]
            ca = 'ca="test.pem"\n' if trust else ""
            cfg.write_text(f'host="127.0.0.1"\nport={port}\n{ca}', encoding="ascii")
            proc = await asyncio.create_subprocess_exec(
                *command, cwd=work, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(proc.communicate((code + "\n").encode()), 15)
            assert all(value.encode() not in out for value in (code, previous, body))
            assert expected.encode() in out, out
            success = expected == "Paired"
            assert (proc.returncode == 0) == success, out
            assert credential.read_text() == (body if success else previous)

    await check(401, secrets.token_hex(32), "HTTP 401")
    await check(403, "proxy" * 100, "HTTP 403")
    await check(201, "invalid-device-key", "HTTP 201")
    await check(201, secrets.token_hex(32), "curl 60", trust=False)
    await check(201, secrets.token_hex(32), "Paired")
    credential.unlink()
    cfg.unlink()


async def exercise(binary, work):
    tls = make_tls(work)
    cfg = work / "config.toml"
    binary = Path(shutil.copy2(binary, work))
    await check_pair_command(binary, work, tls)
    menu_command = [binary] if os.name == "nt" else [binary, "setup"]
    initial = subprocess.check_output(menu_command, input=b"q\n", cwd=work.parent).decode()
    for item in ("当前服务器：暂无", "A 增加服务器", "B 删除服务器", "C 修改服务器", "D 启动服务"):
        assert item in initial, initial

    async def menu(lines=""):
        proc = await asyncio.create_subprocess_exec(
            *menu_command, cwd=work.parent,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(proc.communicate((lines + "q\n").encode()), 15)
        assert proc.returncode == 0, out
        return out.decode()

    assert "F 远程控制开关\nU 卸载软件\n状态自动更新" in initial.replace("\r\n", "\n")
    assert "E 卸载软件" not in initial
    assert "确认卸载" not in await menu("E\n")
    assert "确认卸载" in await menu("u\nno\n")
    assert "请先增加服务器" in await menu("F\n")
    assert not cfg.exists()

    async def pair(action):
        code, token = secrets.token_hex(32), secrets.token_hex(32)

        async def handle(reader, writer):
            request = await reader.readuntil(b"\r\n\r\n")
            assert request.startswith(b"POST /api/v2/agent/pair ")
            assert ("X-Pairing-Code: " + code).encode() in request
            writer.write(b"HTTP/1.1 201 Created\r\nContent-Length: 64\r\n"
                         b"Connection: close\r\n\r\n" + token.encode())
            await writer.drain()
            writer.close()

        async with await asyncio.start_server(handle, "127.0.0.1", 0, ssl=tls) as panel:
            port = panel.sockets[0].getsockname()[1]
            out = await menu(f"{action}\n127.0.0.1:{port}\n{code}\n")
            assert "配对成功" in out and token not in out and code not in out, out
        return port, token

    async def listen(stack, port, token, welcome=None):
        states = asyncio.Queue()
        sockets = []

        async def handler(ws):
            try:
                assert ws.request_headers["Authorization"] == "Device " + token
                assert (await ws.recv()).startswith(b"\x0a")
                sockets.append(ws)
                if welcome is not None:
                    await asyncio.wait_for(welcome.wait(), 8)
                await ws.send(b"\x12\x24\x08\x03\x12\x20" + b"a"*32)
                async for packet in ws:
                    if packet.startswith(b"\x22"):
                        states.put_nowait(ws)
                        await ws.send(b"\x58\x01")
            except ConnectionClosed:
                pass

        await stack.enter_async_context(serve(handler, "127.0.0.1", port, ssl=tls,
                                             subprotocols=["wushang-v3"]))

        async def state():
            return await asyncio.wait_for(states.get(), 15)
        return state, sockets

    cfg.write_text('host="legacy.example.org"\nport=443\nmanagement=true\n'
                   'processes=["demo"]\nservices=["worker"]\n', encoding="ascii")
    legacy = work / "device.token"
    legacy.write_text(secrets.token_hex(32), encoding="ascii")
    assert "1）legacy.example.org 未连接" in await menu()
    assert "服务器编号无效" in await menu("B\n0\n")
    assert "操作失败" in await menu("C\n1\n127.0.0.1\ninvalid\n")
    assert legacy.exists() and "management=true" in cfg.read_text()
    out = await menu("F\n")
    assert "F 远程控制开关（当前：可控）" in out and "服务器编号" not in out
    assert "F 远程控制开关（当前：只读）" in await menu()
    server, = tomllib.loads(cfg.read_text())["servers"]
    assert not server["management"] and server["token"] == "device.token"
    assert server["processes"] == ["demo"] and server["services"] == ["worker"]
    assert "已切换为可控" in await menu("f\n")
    assert "暂无" in await menu("b\n1\ny\n")
    assert not legacy.exists()
    cfg.write_text('ca="test.pem"\n', encoding="ascii")
    first = await pair("a")
    assert "该服务器已存在" in await menu(f"A\n127.0.0.1:{first[0]}\n")
    before = cfg.read_bytes()
    assert "操作失败" in await menu("C\n1\n127.0.0.1:1\ninvalid\n")
    assert cfg.read_bytes() == before
    assert "未连接" in await menu("B\n1\nn\nU\nno\n")
    async with AsyncExitStack() as stack:
        welcome = asyncio.Event()
        next1, connections = await listen(stack, *first, welcome)
        proc = await asyncio.create_subprocess_exec(binary, "setup", cfg, cwd=work,
                                                     stdin=asyncio.subprocess.PIPE,
                                                     stdout=asyncio.subprocess.PIPE)
        try:
            proc.stdin.write(b"D\n")
            await proc.stdin.drain()
            pending = f"1）127.0.0.1:{first[0]} 连接中".encode()
            await asyncio.wait_for(proc.stdout.readuntil(pending), 5)
            welcome.set()
            stable = await next1()
            # A delayed Welcome must update the existing menu without a second keypress.
            online = f"1）127.0.0.1:{first[0]} 已连接".encode()
            await asyncio.wait_for(proc.stdout.readuntil(online), 5)
            stable.transport.abort()
            await asyncio.wait_for(proc.stdout.readuntil(pending), 5)
            stable = await next1()
            await asyncio.wait_for(proc.stdout.readuntil(online), 5)
            second = await pair("A")
            next2, _ = await listen(stack, *second)
            ws = await next2()
            out = await menu()
            assert out.count("已连接") == 2, out
            names = subprocess.check_output([binary, "token-files", cfg], cwd=work, text=True)
            assert [Path(work, name).read_text() for name in names.splitlines()] == [first[1], second[1]]
            ws.transport.abort()
            previous = ws
            ws = await next2()
            assert ws is not previous
            before = cfg.read_bytes()
            assert "服务器编号无效" in await menu("F\n3\nF\n\n")
            assert cfg.read_bytes() == before
            out = await menu("F\n2\n")
            assert "已切换为可控" in out and "允许远程结束进程、启停和重启服务、管理服务自启动" in out
            servers = tomllib.loads(cfg.read_text())["servers"]
            assert [s["management"] for s in servers] == [False, True]
            assert all("services" not in s for s in servers)
            await asyncio.wait_for(ws.wait_closed(), 10)
            assert await next2() is not ws
            third = await pair("c\n2")
            assert not tomllib.loads(cfg.read_text())["servers"][1]["management"]
            next3, _ = await listen(stack, *third)
            ws = await next3()
            assert second[1] not in [p.read_text() for p in work.glob("*.token")]
            assert "已删除" in await menu("b\n2\ny\n")
            await asyncio.wait_for(ws.wait_closed(), 10)
            assert await next1() is stable and not stable.closed and len(connections) == 2
            assert (await menu()).count("已连接") == 1
            assert "暂无" in await menu("b\n1\ny\n")
            await asyncio.wait_for(stable.wait_closed(), 10)
            assert not list(work.glob("*.token"))
            last = await pair("a")
            next4, _ = await listen(stack, *last)
            await next4()
            proc.stdin.write(b"q\n")
            await proc.stdin.drain()
            assert await asyncio.wait_for(proc.wait(), 10) == 0
        finally:
            if proc.returncode is None:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 10)
        assert "已连接" not in await menu()
        print("OK: parallel sessions, status, reconnect, hot add/edit/delete and re-add")


if __name__ == "__main__":
    if os.name == "posix":
        os.umask(0o077)
    signatures = Path(__file__).resolve().parents[1] / ".signature"
    signatures.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=signatures) as directory:
        asyncio.run(exercise(Path(sys.argv[1]).resolve(), Path(directory)))
