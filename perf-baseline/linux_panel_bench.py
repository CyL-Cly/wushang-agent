#!/usr/bin/env python3
"""Self-contained Linux A/B benchmark script for the Wushang panel backend.

Measures RSS, PSS, VmHWM, VmSize, Threads, open FDs, CPU%, and context switches
across 5 representative scenarios using only Python 3 standard library modules.
"""

import argparse
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def find_panel_pid() -> int:
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                cmd = f.read().decode("utf-8", errors="ignore")
            if "wushang-agent" in cmd and " run " not in cmd:
                return int(entry)
        except OSError:
            continue
    raise RuntimeError("Could not auto-detect wushang-agent PID; pass --pid explicitly.")


def parse_kv_kb(path: str, keys: set[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if ":" not in line:
                    continue
                k, rest = line.split(":", 1)
                if k in keys:
                    tok = rest.strip().split()[0]
                    out[k] = int(tok)
    except OSError:
        pass
    return out


def read_cpu_ticks(pid: int) -> tuple[int, int]:
    with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="ignore") as f:
        data = f.read()
    rp = data.rfind(")")
    fields = data[rp + 2 :].split()
    # fields[11] = utime, fields[12] = stime (0-based after comm+space)
    return int(fields[11]), int(fields[12])


def count_fds(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return -1


def sample_proc(pid: int) -> dict:
    status = parse_kv_kb(
        f"/proc/{pid}/status",
        {"VmRSS", "VmHWM", "VmSize", "Threads", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"},
    )
    smaps = parse_kv_kb(f"/proc/{pid}/smaps_rollup", {"Pss", "Rss", "Private_Dirty", "Swap"})
    ut, st = read_cpu_ticks(pid)
    return {
        "ts": time.monotonic(),
        "rss_kb": status.get("VmRSS", 0),
        "hwm_kb": status.get("VmHWM", 0),
        "vmsize_kb": status.get("VmSize", 0),
        "pss_kb": smaps.get("Pss", status.get("VmRSS", 0)),
        "private_dirty_kb": smaps.get("Private_Dirty", 0),
        "swap_kb": smaps.get("Swap", 0),
        "threads": status.get("Threads", 0),
        "fds": count_fds(pid),
        "vol_ctxt": status.get("voluntary_ctxt_switches", 0),
        "nonvol_ctxt": status.get("nonvoluntary_ctxt_switches", 0),
        "cpu_ticks": ut + st,
    }


def summarize_window(samples: list[dict]) -> dict:
    if not samples:
        return {}
    first, last = samples[0], samples[-1]
    dt = max(1e-6, last["ts"] - first["ts"])
    hz = os.sysconf("SC_CLK_TCK")
    cpu_pct = ((last["cpu_ticks"] - first["cpu_ticks"]) / hz) / dt * 100.0
    vol_s = (last["vol_ctxt"] - first["vol_ctxt"]) / dt
    nonvol_s = (last["nonvol_ctxt"] - first["nonvol_ctxt"]) / dt
    return {
        "duration_sec": round(dt, 2),
        "samples": len(samples),
        "rss_mb_avg": round(statistics.mean(s["rss_kb"] for s in samples) / 1024.0, 2),
        "rss_mb_max": round(max(s["rss_kb"] for s in samples) / 1024.0, 2),
        "rss_mb_start": round(first["rss_kb"] / 1024.0, 2),
        "rss_mb_end": round(last["rss_kb"] / 1024.0, 2),
        "rss_mb_delta": round((last["rss_kb"] - first["rss_kb"]) / 1024.0, 2),
        "pss_mb_avg": round(statistics.mean(s["pss_kb"] for s in samples) / 1024.0, 2),
        "pss_mb_max": round(max(s["pss_kb"] for s in samples) / 1024.0, 2),
        "hwm_mb_max": round(max(s["hwm_kb"] for s in samples) / 1024.0, 2),
        "vmsize_mb_max": round(max(s["vmsize_kb"] for s in samples) / 1024.0, 2),
        "private_dirty_mb_end": round(last["private_dirty_kb"] / 1024.0, 2),
        "threads_max": max(s["threads"] for s in samples),
        "threads_end": last["threads"],
        "fds_max": max(s["fds"] for s in samples),
        "cpu_pct_avg": round(cpu_pct, 3),
        "vol_ctxt_per_sec": round(vol_s, 1),
        "nonvol_ctxt_per_sec": round(nonvol_s, 1),
    }


class Sampler:
    def __init__(self, pid: int, interval: float = 0.5):
        self.pid = pid
        self.interval = interval
        self._stop = threading.Event()
        self.samples: list[dict] = []
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        self.samples.append(sample_proc(self.pid))
        while not self._stop.wait(self.interval):
            try:
                self.samples.append(sample_proc(self.pid))
            except OSError:
                break

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join(timeout=5.0)
        try:
            self.samples.append(sample_proc(self.pid))
        except OSError:
            pass


class PanelClient:
    def __init__(self, base_url: str, insecure: bool = False):
        parsed = urllib.parse.urlparse(base_url.rstrip("/"))
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.prefix = parsed.path.rstrip("/")
        self.insecure = insecure
        self.cookie = ""
        self.tab_id = "bench-tab-1"
        self.ssl_ctx = None
        if self.scheme == "https":
            self.ssl_ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()

    def _conn(self, timeout: float = 30.0) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.ssl_ctx)
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = self._conn(timeout)
        try:
            hdrs = {"X-Wushang": "1", "Connection": "close"}
            if self.cookie:
                hdrs["Cookie"] = self.cookie
            if headers:
                hdrs.update(headers)
            conn.request(method, self.prefix + path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def login(self, username: str, password: str) -> bool:
        payload = json.dumps({"username": username, "password": password}).encode("utf-8")
        status, hdrs, _ = self.request(
            "POST",
            "/api/auth/login",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        if status == 200 and "set-cookie" in hdrs:
            self.cookie = hdrs["set-cookie"].split(";", 1)[0]
            return True
        return False

    def presence(self, visible: bool) -> int:
        payload = json.dumps({"tab_id": self.tab_id, "visible": visible}).encode("utf-8")
        status, _, _ = self.request(
            "POST",
            "/api/monitor/presence",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        return status


def run_idle_hidden(client: PanelClient, pid: int, idle_sec: int) -> dict:
    if client.cookie:
        client.presence(False)
    time.sleep(1.0)
    with Sampler(pid, interval=1.0) as s:
        time.sleep(idle_sec)
    return summarize_window(s.samples)


def run_static_assets(client: PanelClient, pid: int) -> dict:
    gzip_count = 0
    raw_bytes = 0
    asset_paths: list[str] = ["/"]
    with Sampler(pid, interval=0.25) as s:
        st, hdrs, html = client.request("GET", "/", headers={"Accept-Encoding": "gzip"})
        raw_bytes += len(html)
        if hdrs.get("content-encoding") == "gzip":
            gzip_count += 1
        text = html.decode("utf-8", errors="ignore")
        if hdrs.get("content-encoding") == "gzip":
            import gzip

            try:
                text = gzip.decompress(html).decode("utf-8", errors="ignore")
            except OSError:
                text = ""
        found = set(re.findall(r"""(?:src|href)=["'](/[^"']+)["']""", text))
        for p in sorted(found):
            if p.startswith(client.prefix + "/"):
                p = p[len(client.prefix) :]
            if p.startswith("/assets/"):
                asset_paths.append(p)
        for p in asset_paths[1:]:
            st, hdrs, data = client.request("GET", p, headers={"Accept-Encoding": "gzip"})
            if st == 200:
                raw_bytes += len(data)
                if hdrs.get("content-encoding") == "gzip":
                    gzip_count += 1
    out = summarize_window(s.samples)
    out.update(
        {
            "assets_fetched": len(asset_paths),
            "gzip_responses": gzip_count,
            "wire_bytes": raw_bytes,
        }
    )
    return out


def run_active_dashboard(client: PanelClient, pid: int, duration_sec: int = 30) -> dict:
    client.presence(True)
    lat_overview: list[float] = []
    lat_tasks: list[float] = []
    end_at = time.monotonic() + duration_sec
    last_task = 0.0
    with Sampler(pid, interval=0.5) as s:
        while time.monotonic() < end_at:
            t0 = time.monotonic()
            st, _, _ = client.request(
                "GET",
                "/api/overview",
                headers={"X-Panel-Tab": client.tab_id, "X-Panel-Visible": "1"},
            )
            if st == 200:
                lat_overview.append((time.monotonic() - t0) * 1000.0)
            if time.monotonic() - last_task >= 4.0:
                last_task = time.monotonic()
                t1 = time.monotonic()
                st2, _, _ = client.request(
                    "GET",
                    "/api/tasks",
                    headers={"X-Panel-Tab": client.tab_id, "X-Panel-Visible": "1"},
                )
                if st2 == 200:
                    lat_tasks.append((time.monotonic() - t1) * 1000.0)
            time.sleep(2.0)
    out = summarize_window(s.samples)
    out["overview_p50_ms"] = round(statistics.median(lat_overview), 2) if lat_overview else None
    out["overview_max_ms"] = round(max(lat_overview), 2) if lat_overview else None
    out["tasks_p50_ms"] = round(statistics.median(lat_tasks), 2) if lat_tasks else None
    return out


def run_heavy_read_and_keepalive(client: PanelClient, pid: int, conns_n: int = 32) -> dict:
    conns: list[http.client.HTTPConnection] = []
    hist_bytes = 0
    proc_bytes = 0
    with Sampler(pid, interval=0.5) as s:
        st, _, data = client.request("GET", "/api/monitor/history?minutes=10080", timeout=30.0)
        if st == 200:
            hist_bytes = len(data)
        st, _, data = client.request("GET", "/api/monitor/processes", timeout=30.0)
        if st == 200:
            proc_bytes = len(data)
        for _ in range(conns_n):
            try:
                c = client._conn(timeout=30.0)
                hdrs = {"X-Wushang": "1", "Connection": "keep-alive"}
                if client.cookie:
                    hdrs["Cookie"] = client.cookie
                c.request("GET", client.prefix + "/api/overview", headers=hdrs)
                r = c.getresponse()
                r.read()
                conns.append(c)
            except Exception:
                pass
        time.sleep(15.0)
        for c in conns:
            try:
                c.close()
            except Exception:
                pass
    out = summarize_window(s.samples)
    out.update(
        {
            "keepalive_opened": len(conns),
            "history_7d_bytes": hist_bytes,
            "processes_bytes": proc_bytes,
        }
    )
    return out


def stream_upload(client: PanelClient, total_mb: int) -> tuple[int, float]:
    total_bytes = total_mb * 1024 * 1024
    chunk = b"A" * (64 * 1024)
    path = f"{client.prefix}/api/files/upload?path=/tmp&name=wushang-bench.bin&overwrite=1"
    t0 = time.monotonic()
    conn = client._conn(timeout=120.0)
    try:
        conn.putrequest("POST", path)
        conn.putheader("X-Wushang", "1")
        if client.cookie:
            conn.putheader("Cookie", client.cookie)
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(total_bytes))
        conn.putheader("Connection", "close")
        conn.endheaders()
        rem = total_bytes
        while rem > 0:
            n = min(rem, len(chunk))
            conn.send(chunk if n == len(chunk) else chunk[:n])
            rem -= n
        resp = conn.getresponse()
        resp.read()
        return resp.status, (time.monotonic() - t0)
    finally:
        conn.close()


def run_upload_and_login_spike(
    client: PanelClient,
    pid: int,
    upload_mb: int,
    username: str,
    password: str,
) -> dict:
    login_statuses: list[int] = []
    upload_status = 0
    upload_sec = 0.0

    def do_login() -> int:
        payload = json.dumps({"username": username, "password": password}).encode("utf-8")
        st, _, _ = client.request(
            "POST",
            "/api/auth/login",
            body=payload,
            headers={"Content-Type": "application/json"},
            timeout=60.0,
        )
        return st

    with Sampler(pid, interval=0.25) as s:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            f_up = ex.submit(stream_upload, client, upload_mb)
            f_logins = [ex.submit(do_login) for _ in range(5)]
            upload_status, upload_sec = f_up.result()
            login_statuses = [f.result() for f in f_logins]

    # Cleanup uploaded benchmark file
    if os.path.exists("/tmp/wushang-bench.bin"):
        try:
            os.remove("/tmp/wushang-bench.bin")
        except OSError:
            pass
    elif client.cookie:
        try:
            client.request(
                "POST",
                "/api/files/delete",
                body=json.dumps({"paths": ["/tmp/wushang-bench.bin"], "permanent": True}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
        except Exception:
            pass

    out = summarize_window(s.samples)
    out.update(
        {
            "upload_mb": upload_mb,
            "upload_status": upload_status,
            "upload_sec": round(upload_sec, 2),
            "login_statuses": login_statuses,
        }
    )
    return out


def format_markdown(result: dict, baseline: dict | None = None) -> str:
    lines = [
        f"# Wushang Linux Panel Benchmark Report",
        "",
        f"- URL: `{result['url']}`",
        f"- PID: `{result['pid']}`",
        f"- Timestamp: `{result['timestamp']}`",
        "",
        "| Scenario | RSS avg (MB) | RSS max (MB) | PSS avg (MB) | VmHWM max (MB) | CPU avg (%) | Threads max | FDs max | Ctxt/s |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, m in result["scenarios"].items():
        if not m:
            continue
        lines.append(
            f"| `{name}` | {m.get('rss_mb_avg', '-')} | {m.get('rss_mb_max', '-')} | "
            f"{m.get('pss_mb_avg', '-')} | {m.get('hwm_mb_max', '-')} | {m.get('cpu_pct_avg', '-')} | "
            f"{m.get('threads_max', '-')} | {m.get('fds_max', '-')} | {m.get('vol_ctxt_per_sec', '-')} |"
        )
    if baseline:
        lines.extend(["", "## Delta vs Baseline", "", "| Scenario | RSS avg Δ (MB) | PSS avg Δ (MB) | VmHWM Δ (MB) | CPU Δ (%) | Threads Δ |", "| --- | ---: | ---: | ---: | ---: | ---: |"])
        for name, m in result["scenarios"].items():
            bm = baseline.get("scenarios", {}).get(name)
            if not bm or not m:
                continue
            lines.append(
                f"| `{name}` | {m['rss_mb_avg'] - bm['rss_mb_avg']:+.2f} | "
                f"{m['pss_mb_avg'] - bm['pss_mb_avg']:+.2f} | "
                f"{m['hwm_mb_max'] - bm['hwm_mb_max']:+.2f} | "
                f"{m['cpu_pct_avg'] - bm['cpu_pct_avg']:+.3f} | "
                f"{m['threads_max'] - bm['threads_max']:+d} |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark Wushang Linux panel RAM and CPU usage.")
    ap.add_argument("--url", required=True, help="Panel base URL including secret entry prefix")
    ap.add_argument("--pid", type=int, default=0, help="wushang-agent PID (auto-detected if omitted)")
    ap.add_argument("--username", default="", help="Panel username for authenticated scenarios")
    ap.add_argument("--password", default="", help="Panel password for authenticated scenarios")
    ap.add_argument("--idle-sec", type=int, default=60, help="Idle scenario duration in seconds")
    ap.add_argument("--upload-mb", type=int, default=100, help="Streaming upload size in MiB")
    ap.add_argument("--keepalive-conns", type=int, default=32, help="Number of persistent keep-alive connections")
    ap.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    ap.add_argument("--out-json", default="", help="Write JSON report to this path")
    ap.add_argument("--out-md", default="", help="Write Markdown report to this path")
    ap.add_argument("--compare", default="", help="Baseline JSON report path for A/B diff")
    args = ap.parse_args()

    pid = args.pid or find_panel_pid()
    client = PanelClient(args.url, insecure=args.insecure)
    scenarios: dict[str, dict] = {}

    if args.username and args.password:
        if not client.login(args.username, args.password):
            print("Warning: login failed; authenticated scenarios will be skipped.", file=sys.stderr)

    print(f"[1/5] idle_hidden ({args.idle_sec}s)...", file=sys.stderr)
    scenarios["idle_hidden"] = run_idle_hidden(client, pid, args.idle_sec)

    print("[2/5] static_assets...", file=sys.stderr)
    scenarios["static_assets"] = run_static_assets(client, pid)

    if client.cookie:
        print("[3/5] active_dashboard (30s)...", file=sys.stderr)
        scenarios["active_dashboard"] = run_active_dashboard(client, pid, 30)

        print(f"[4/5] heavy_read_and_keepalive ({args.keepalive_conns} conns)...", file=sys.stderr)
        scenarios["heavy_read_and_keepalive"] = run_heavy_read_and_keepalive(client, pid, args.keepalive_conns)

        print(f"[5/5] upload_and_login_spike ({args.upload_mb} MB + 5 logins)...", file=sys.stderr)
        scenarios["upload_and_login_spike"] = run_upload_and_login_spike(
            client, pid, args.upload_mb, args.username, args.password
        )
        client.presence(False)

    result = {
        "url": args.url,
        "pid": pid,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scenarios": scenarios,
    }
    baseline = None
    if args.compare:
        with open(args.compare, "r", encoding="utf-8") as f:
            baseline = json.load(f)

    md = format_markdown(result, baseline)
    print(md)
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
