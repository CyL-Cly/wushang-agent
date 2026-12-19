"""Differential oracle: run baseline and candidate agents concurrently against
separate loopback panels, subscribe topics, capture complete snapshots and compare."""
import asyncio, json, secrets, shutil, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from bench import make_tls, subscription, WELCOME
import wushang_pb2 as pb
from websockets.legacy.server import serve


class AgentRun:
    def __init__(self, name, binary, topics, seconds, management=False):
        self.name, self.binary, self.topics, self.seconds, self.management = name, binary, topics, seconds, management
        self.frames = []  # (t, Frame)
        self.connected = asyncio.Event()
        self.done = asyncio.Event()
        self.proc = None
        self.work = None

    async def start(self):
        self.work = Path(tempfile.mkdtemp(prefix=f"oracle-{self.name}-"))
        tls = make_tls(self.work)
        token = secrets.token_hex(32)
        (self.work / "device.token").write_text(token, encoding="ascii")
        run = self

        async def handler(ws):
            try:
                assert ws.request_headers["Authorization"] == "Device " + token
                hello = await ws.recv()
                assert hello.startswith(b"\x0a")
                await ws.send(WELCOME)
                await ws.send(subscription(self.topics, 1))
                run.connected.set()
                async def rx():
                    async for p in ws:
                        f = pb.Frame(); f.ParseFromString(p)
                        run.frames.append((time.monotonic(), f))
                async def tx():
                    while not run.done.is_set():
                        await asyncio.sleep(5)
                        f = pb.Frame(); f.heartbeat = int(time.time())
                        await ws.send(f.SerializeToString())
                t1, t2 = asyncio.create_task(rx()), asyncio.create_task(tx())
                await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
                t1.cancel(); t2.cancel()
            except Exception as exc:
                if not run.done.is_set():
                    print(f"[{run.name}] handler: {exc!r}", file=sys.stderr)

        self.server = await serve(handler, "127.0.0.1", 0, ssl=tls, subprotocols=["wushang-v2"])
        port = self.server.sockets[0].getsockname()[1]
        self.work.joinpath("config.toml").write_text(
            f'host="127.0.0.1"\nport={port}\nca="test.pem"\n' + ("management=true\n" if self.management else ""),
            encoding="ascii")
        self.proc = await asyncio.create_subprocess_exec(
            str(self.binary), "run", cwd=str(self.work),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(self.connected.wait(), 15)

    async def collect(self):
        await asyncio.sleep(self.seconds)
        self.done.set()
        if self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill(); await self.proc.wait()
        self.server.close(); await self.server.wait_closed()
        shutil.rmtree(self.work, ignore_errors=True)

    def snapshots(self, topic):
        """Reassemble multi-frame snapshots (more=true chunks)."""
        out, rows, removed = [], {}, []
        accumulating = False
        for t, f in self.frames:
            if not f.HasField("snapshot") or f.snapshot.topic != topic:
                continue
            s = f.snapshot
            if not accumulating:
                if not s.delta:
                    rows = {}
                removed = []
            for r in s.rows:
                rows[r.key] = r
            for k in s.removed:
                rows.pop(k, None); removed.append(k)
            if s.more:
                accumulating = True
                continue
            accumulating = False
            out.append({"t": t, "revision": s.revision, "delta": s.delta,
                        "rows": dict(rows), "removed": list(removed)})
        return out


def row_view(r):
    return {"labels": dict(r.labels), "metrics": dict(r.metrics), "allowed": sorted(r.allowed)}


def compare_topic(topic, a_snaps, b_snaps, label_fields=None, static_metrics=()):
    report = {"topic": topic, "a_snapshots": len(a_snaps), "b_snapshots": len(b_snaps)}
    if not a_snaps or not b_snaps:
        report["error"] = "missing snapshots"
        return report
    a, b = row_view_map(a_snaps[0]), row_view_map(b_snaps[0])
    common = sorted(set(a) & set(b))
    only_a = sorted(set(a) - set(b)); only_b = sorted(set(b) - set(a))
    label_diffs, metric_diffs, allowed_diffs = [], [], []
    for k in common:
        ra, rb = a[k], b[k]
        if ra["labels"] != rb["labels"]:
            label_diffs.append({"key": k, "a": ra["labels"], "b": rb["labels"]})
        for m in static_metrics:
            va, vb = ra["metrics"].get(m), rb["metrics"].get(m)
            if va != vb:
                metric_diffs.append({"key": k, "metric": m, "a": va, "b": vb})
        if ra["allowed"] != rb["allowed"]:
            allowed_diffs.append({"key": k, "a": ra["allowed"], "b": rb["allowed"]})
    report.update({
        "rows_a": len(a), "rows_b": len(b), "common": len(common),
        "only_a": len(only_a), "only_b": len(only_b),
        "only_a_sample": only_a[:5], "only_b_sample": only_b[:5],
        "label_diffs": len(label_diffs), "label_diff_sample": label_diffs[:3],
        "static_metric_diffs": len(metric_diffs), "static_metric_diff_sample": metric_diffs[:3],
        "allowed_diffs": len(allowed_diffs), "allowed_diff_sample": allowed_diffs[:3],
    })
    # labels keys consistency across all rows
    a_lblkeys = sorted({tuple(sorted(r["labels"])) for r in a.values()})
    b_lblkeys = sorted({tuple(sorted(r["labels"])) for r in b.values()})
    report["label_key_shapes_a"] = [list(x) for x in a_lblkeys]
    report["label_key_shapes_b"] = [list(x) for x in b_lblkeys]
    # delta snapshots after first: check no row loses labels vs first occurrence shape and no crash
    report["b_later_snapshot_rows"] = [len(s["rows"]) for s in b_snaps[1:6]]
    report["b_later_removed"] = [len(s["removed"]) for s in b_snaps[1:6]]
    return report


def row_view_map(snap):
    return {k: row_view(r) for k, r in snap["rows"].items()}


async def run_pair(binary_a, binary_b, topics, seconds, management=False):
    pairs = [AgentRun("baseline", binary_a, topics, seconds, management),
             AgentRun("candidate", binary_b, topics, seconds, management)]
    await asyncio.gather(*(p.start() for p in pairs))
    await asyncio.gather(*(p.collect() for p in pairs))
    a, b = pairs
    reports = []
    if "processes" in topics:
        reports.append(compare_topic("processes", a.snapshots("processes"), b.snapshots("processes"),
                                     static_metrics=("pid", "ppid", "started")))
    if "services" in topics:
        reports.append(compare_topic("services", a.snapshots("services"), b.snapshots("services"),
                                     static_metrics=("pid",)))
    if "connections" in topics:
        reports.append(compare_topic("connections", a.snapshots("connections"), b.snapshots("connections"),
                                     static_metrics=("pid", "port", "remotePort")))
    if "startup" in topics:
        reports.append(compare_topic("startup", a.snapshots("startup"), b.snapshots("startup")))
    return reports


async def main():
    a_bin, b_bin = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    out = {"readonly": await run_pair(a_bin, b_bin, ["processes", "services", "connections", "startup"], 8, False),
           "management": await run_pair(a_bin, b_bin, ["processes", "services", "startup"], 5, True)}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    Path(sys.argv[3]).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())