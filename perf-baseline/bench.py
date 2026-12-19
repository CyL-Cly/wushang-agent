"""wushang-agent 常驻资源基线采样脚本（Windows）。

启动本机回环 WSS 面板，用真实 agent 二进制以 `run` 模式连接，按场景下发
Subscription，并周期采样进程 CPU 时间、工作集/私有内存、句柄数与 IO 计数。

依赖：Python 3.11+、`pip install websockets==13.1 cryptography`

用法：
    python perf-baseline/bench.py build/wushang-agent.exe --seconds 25 --out perf-baseline/results.json
"""
import argparse
import asyncio
import ctypes
import datetime
import hashlib
import ipaddress
import json
import os
import platform
import secrets
import shutil
import ssl
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from websockets.legacy.server import serve

WELCOME = b"\x12\x05\x08\x02\x12\x01A"  # Frame.Welcome(version=2, session="A")

SCENARIOS = [
    ("idle", [], "空闲：已连接、无订阅"),
    ("performance", [(["performance"], 1)], "订阅 performance@1s"),
    ("processes", [(["processes"], 1)], "订阅 processes@1s"),
    ("connections", [(["connections"], 1)], "订阅 connections@1s"),
    ("services", [(["services"], 1)], "订阅 services@1s"),
    ("startup", [(["startup"], 1)], "订阅 startup@1s"),
    ("all", [(["performance", "processes", "connections", "services"], 1)], "订阅全部@1s"),
    ("processes-10s", [(["processes"], 10)], "订阅 processes@10s"),
    ("connections-10s", [(["connections"], 10)], "订阅 connections@10s"),
    ("performance-10s", [(["performance"], 10)], "订阅 performance@10s"),
]

FRAME_TAGS = {0x1A: "host", 0x22: "state", 0x32: "snapshot", 0x58: "heartbeat_in"}


def make_tls(work: Path) -> ssl.SSLContext:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = work / "test.pem", work / "test.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_path, key_path)
    return tls


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def frame_field(field_no: int, payload: bytes) -> bytes:
    return varint((field_no << 3) | 2) + varint(len(payload)) + payload


def subscription(topics, seconds: int) -> bytes:
    body = b"".join(varint((1 << 3) | 2) + varint(len(t)) + t.encode() for t in topics)
    body += varint((2 << 3) | 0) + varint(seconds)
    return frame_field(5, body)


class Proc:
    """对子进程的只读采样器（PROCESS_QUERY_LIMITED_INFORMATION）。"""

    class PMC(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class IO(ctypes.Structure):
        _fields_ = [
            (n, ctypes.c_ulonglong)
            for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                      "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")
        ]

    def __init__(self, pid: int):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        self.k32, self.psapi = k32, psapi
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.c_void_p] * 4
        k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        self.h = k32.OpenProcess(0x1000 | 0x0400, False, pid)  # QUERY_LIMITED_INFORMATION | QUERY_INFORMATION

    def sample(self):
        k32 = self.k32
        c, e, k, u = (wintypes.FILETIME() for _ in range(4))
        assert k32.GetProcessTimes(self.h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u))
        ticks = lambda f: (f.dwHighDateTime << 32) | f.dwLowDateTime
        cpu = (ticks(k) + ticks(u)) / 1e7
        pmc = self.PMC()
        pmc.cb = ctypes.sizeof(pmc)
        assert self.psapi.GetProcessMemoryInfo(self.h, ctypes.byref(pmc), pmc.cb)
        handles = wintypes.DWORD()
        k32.GetProcessHandleCount(self.h, ctypes.byref(handles))
        io = self.IO()
        k32.GetProcessIoCounters(self.h, ctypes.byref(io))
        return {
            "cpu": cpu, "ws": pmc.WorkingSetSize, "peak_ws": pmc.PeakWorkingSetSize,
            "private": pmc.PagefileUsage, "handles": handles.value,
            "read_bytes": io.ReadTransferCount, "write_bytes": io.WriteTransferCount,
        }

    def close(self):
        if self.h:
            self.k32.CloseHandle(self.h)


async def run_scenario(binary: Path, topic_sets, seconds: float, label: str, sample_every: float, warmup: float):
    work = Path(tempfile.mkdtemp(prefix="wushang-bench-"))
    tls = make_tls(work)
    token = secrets.token_hex(32)
    (work / "device.token").write_text(token, encoding="ascii")
    stats = {v: 0 for v in FRAME_TAGS.values()}
    stats["bytes_in"] = 0
    stats["snap_bytes"] = 0
    connected = asyncio.Event()
    finished = asyncio.Event()

    async def handler(ws):
        try:
            if ws.request_headers.get("Authorization") != "Device " + token:
                return
            hello = await ws.recv()
            assert isinstance(hello, bytes) and hello.startswith(b"\x0a")
            await ws.send(WELCOME)
            for topics, sec in topic_sets:
                await ws.send(subscription(topics, sec))
            connected.set()

            async def rx():
                async for p in ws:
                    stats["bytes_in"] += len(p)
                    if p and p[0] in FRAME_TAGS:
                        name = FRAME_TAGS[p[0]]
                        stats[name] += 1
                        if name == "snapshot":
                            stats["snap_bytes"] += len(p)

            async def tx():  # 回心跳，避免 Agent 因 25s 未收到面板帧而断开
                while not finished.is_set():
                    await asyncio.sleep(5)
                    await ws.send(b"\x58" + varint(int(time.time())))

            t1, t2 = asyncio.create_task(rx()), asyncio.create_task(tx())
            await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            t1.cancel()
            t2.cancel()
        except Exception as exc:  # noqa: BLE001
            if not finished.is_set():
                print(f"[{label}] panel handler ended: {exc!r}", file=sys.stderr)

    async with serve(handler, "127.0.0.1", 0, ssl=tls, subprotocols=["wushang-v2"]) as server:
        port = server.sockets[0].getsockname()[1]
        (work / "config.toml").write_text(
            f'host="127.0.0.1"\nport={port}\nca="test.pem"\n', encoding="ascii")
        proc = await asyncio.create_subprocess_exec(
            str(binary), "run", cwd=str(work), stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(connected.wait(), 15)
            sampler = Proc(proc.pid)
            try:
                await asyncio.sleep(warmup)  # 预热：等待建连后的初始化与首个采样周期
                s0 = sampler.sample()
                t0 = time.monotonic()
                samples = []
                while time.monotonic() - t0 < seconds:
                    await asyncio.sleep(sample_every)
                    samples.append({"t": round(time.monotonic() - t0, 2), **sampler.sample()})
                wall = time.monotonic() - t0
                s1 = sampler.sample()
                cpu_s = s1["cpu"] - s0["cpu"]
                cpu_pct = cpu_s / wall * 100
                result = {
                    "scenario": label, "seconds": round(wall, 2), "pid": proc.pid,
                    "cpu_total_s": round(cpu_s, 3),
                    "cpu_pct_of_one_core": round(cpu_pct, 3),
                    "cpu_pct_of_all_cores": round(cpu_pct / (os.cpu_count() or 1), 4),
                    "ws_start_kb": round(s0["ws"] / 1024), "ws_end_kb": round(s1["ws"] / 1024),
                    "private_start_kb": round(s0["private"] / 1024),
                    "private_end_kb": round(s1["private"] / 1024),
                    "peak_ws_kb": round(s1["peak_ws"] / 1024),
                    "handles_start": s0["handles"], "handles_end": s1["handles"],
                    "read_bytes_delta": s1["read_bytes"] - s0["read_bytes"],
                    "write_bytes_delta": s1["write_bytes"] - s0["write_bytes"],
                    "frames": dict(stats), "samples": samples,
                }
            finally:
                sampler.close()
        finally:
            finished.set()
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 5)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
    shutil.rmtree(work, ignore_errors=True)
    return result


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", help="wushang-agent.exe 路径")
    ap.add_argument("--seconds", type=float, default=25)
    ap.add_argument("--sample-every", type=float, default=2.0)
    ap.add_argument("--warmup", type=float, default=5.0)
    ap.add_argument("--out", default="perf-baseline/results.json")
    ap.add_argument("--scenarios", default="all", help="逗号分隔场景名，或 all")
    args = ap.parse_args()

    source = Path(args.binary).resolve()
    data = source.read_bytes()
    # 冻结二进制副本：避免并发重新构建替换正在测试的可执行文件
    frozen_dir = Path(tempfile.mkdtemp(prefix="wushang-bench-bin-"))
    frozen = frozen_dir / "wushang-agent-frozen.exe"
    shutil.copy2(source, frozen)
    meta = {
        "timestamp": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "binary_path": str(source), "binary_sha256": hashlib.sha256(data).hexdigest(),
        "binary_size": len(data), "binary_mtime": datetime.datetime.fromtimestamp(
            source.stat().st_mtime).astimezone().isoformat(timespec="seconds"),
        "platform": platform.platform(), "python": platform.python_version(),
        "cpu_count": os.cpu_count(), "hostname": platform.node(),
        "seconds_per_scenario": args.seconds, "warmup_seconds": args.warmup,
    }
    names = [s[0] for s in SCENARIOS] if args.scenarios == "all" else args.scenarios.split(",")
    chosen = [s for s in SCENARIOS if s[0] in names]
    print(json.dumps(meta, ensure_ascii=False), flush=True)
    results = []
    try:
        for key, subs, label in chosen:
            r = await run_scenario(frozen, subs, args.seconds, label, args.sample_every, args.warmup)
            r["scenario_key"] = key
            results.append(r)
            print(json.dumps({k: v for k, v in r.items() if k != "samples"}, ensure_ascii=False), flush=True)
    finally:
        shutil.rmtree(frozen_dir, ignore_errors=True)
    Path(args.out).write_text(
        json.dumps({"meta": meta, "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())