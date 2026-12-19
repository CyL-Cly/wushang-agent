"""Sample per-thread CPU usage of an idle wushang-agent run."""
import asyncio, ctypes, json, secrets, shutil, sys, tempfile, time
from ctypes import wintypes
from pathlib import Path
sys.path.insert(0, r"E:\code\multi-platform\wushang\agent\perf-baseline")
from bench import make_tls, subscription, WELCOME
from websockets.legacy.server import serve

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ThreadID", wintypes.DWORD),
                ("th32OwnerProcessID", wintypes.DWORD), ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
                ("dwFlags", wintypes.DWORD)]

k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
k32.OpenThread.restype = wintypes.HANDLE
k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.GetThreadTimes.argtypes = [wintypes.HANDLE] + [ctypes.c_void_p] * 4
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.QueryProcessCycleTime.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong)]
k32.QueryThreadCycleTime.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong)]
def tcycles(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    out = {}
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            h = k32.OpenThread(0x0800, False, te.th32ThreadID)
            if h:
                c = ctypes.c_ulonglong()
                if k32.QueryThreadCycleTime(h, ctypes.byref(c)):
                    out[te.th32ThreadID] = c.value
                k32.CloseHandle(h)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    return out

def proc_cycles(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    c = ctypes.c_ulonglong()
    ok = k32.QueryProcessCycleTime(h, ctypes.byref(c)) if h else 0
    if h: k32.CloseHandle(h)
    return c.value if ok else -1

def thread_cpu(pid):
    snap = k32.CreateToolhelp32Snapshot(0x4, 0)
    out = {}
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            h = k32.OpenThread(0x0800, False, te.th32ThreadID)
            if h:
                c, e, k, u = (wintypes.FILETIME() for _ in range(4))
                if k32.GetThreadTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
                    t = lambda f: (f.dwHighDateTime << 32) | f.dwLowDateTime
                    out[te.th32ThreadID] = (t(k) + t(u)) / 1e7
                k32.CloseHandle(h)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    return out

async def main():
    binary = Path(sys.argv[1]).resolve()
    seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 30
    topic = sys.argv[3] if len(sys.argv) > 3 else ""
    work = Path(tempfile.mkdtemp(prefix="wushang-thr-"))
    tls = make_tls(work)
    token = secrets.token_hex(32)
    (work / "device.token").write_text(token, encoding="ascii")
    connected = asyncio.Event(); finished = asyncio.Event()
    async def handler(ws):
        try:
            assert ws.request_headers["Authorization"] == "Device " + token
            await ws.recv()
            await ws.send(WELCOME)
            if topic:
                await ws.send(subscription([topic], 1))
            connected.set()
            async def tx():
                while not finished.is_set():
                    await asyncio.sleep(5); await ws.send(b"\x58\x00")
            async for p in ws: pass
        except Exception:
            pass
    async with serve(handler, "127.0.0.1", 0, ssl=tls, subprotocols=["wushang-v2"]) as server:
        port = server.sockets[0].getsockname()[1]
        (work / "config.toml").write_text(f'host="127.0.0.1"\nport={port}\nca="test.pem"\n', encoding="ascii")
        proc = await asyncio.create_subprocess_exec(str(binary), "run", cwd=str(work),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(connected.wait(), 15)
            await asyncio.sleep(6)
            a = thread_cpu(proc.pid); t0 = time.monotonic()
            ca = proc_cycles(proc.pid)
            ta = tcycles(proc.pid)
            await asyncio.sleep(seconds)
            b = thread_cpu(proc.pid); wall = time.monotonic() - t0
            cb = proc_cycles(proc.pid)
            tb = tcycles(proc.pid)
            print(f"cycles_delta={cb-ca} cycles_per_s={(cb-ca)/wall:.0f}")
            cr = sorted(((tb.get(t,0)-ta.get(t,0), t) for t in set(ta)|set(tb)), reverse=True)
            for c, t in cr[:5]:
                print(f"  thread_cycles tid={t} delta={c} ({c/wall:.0f}/s)")
            rows = []
            for tid in sorted(set(a) | set(b)):
                d = b.get(tid, 0) - a.get(tid, 0)
                rows.append((d, tid, a.get(tid, 0), b.get(tid, 0)))
            rows.sort(reverse=True)
            print(f"wall={wall:.1f}s total={sum(r[0] for r in rows):.3f}s")
            for d, tid, x, y in rows:
                print(f"  tid={tid:6d} cpu={d:8.3f}s ({d/wall*100:6.3f}% single core) total={y:.3f}s")
        finally:
            finished.set()
            proc.terminate()
            try: await asyncio.wait_for(proc.wait(), 5)
            except asyncio.TimeoutError: proc.kill(); await proc.wait()
    shutil.rmtree(work, ignore_errors=True)

asyncio.run(main())