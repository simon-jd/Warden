"""Replay a seven-day synthetic normal-alert window through the actual CLI."""
import collections
import cProfile
import datetime as dt
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import pstats
import resource
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

N = 293549
START = "2026-11-16T00:00:00Z"
END = "2026-11-23T00:00:00Z"
MODULE = "detect/report/detection_metrics.py"


def fixture(root):
    counts = collections.Counter()
    base = dt.datetime.fromisoformat(START)
    (root / "empty").write_bytes(b"")
    with (root / "window").open("wb") as stream:
        for i in range(N):
            stamp = base + dt.timedelta(microseconds=(i * 2011234005) % 604800000000)
            disposition = "unreviewed" if i % 9 else ("true_positive" if i % 18 else "false_positive")
            counts[disposition] += 1
            item = dict(alert_id=f"region-01/cluster-{i % 17}/pipeline-{i % 127}/collector-{i % 37}/alert-{i:012}",
                        rule_id=f"service-observation-{i % 32:02}",
                        alerted_at=stamp.isoformat(), disposition=disposition)
            row = (json.dumps(item, ensure_ascii=False) + "\n").encode()
            stream.write(row)
            if i % 32 == 0:
                stream.write(row)
    return counts


def child():
    profiled = sys.argv[2] == "profile"
    path = sys.argv[3]
    sys.argv = [path, "--executions", "empty", "--alerts", "empty", "--observed-until", END,
                "--normal-start", START, "--normal-end", END, "--normal-alerts", "window"]
    if profiled:
        profiler = cProfile.Profile()
        profiler.enable()
    try:
        runpy.run_path(path, run_name="__main__")
    except SystemExit as exc:
        if exc.code != 0:
            raise
    else:
        raise RuntimeError("missing CLI exit")
    if profiled:
        profiler.disable()
        stream = io.StringIO()
        pstats.Stats(profiler, stream=stream).strip_dirs().sort_stats("cumtime").print_stats(18)
        print(stream.getvalue(), file=sys.stderr)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    print(json.dumps(dict(cpu=usage.ru_utime+usage.ru_stime, rss_kib=usage.ru_maxrss)), file=sys.stderr)


def main():
    if sys.platform != "linux":
        raise SystemExit("RSS units in this benchmark require Linux")
    refs = [subprocess.check_output(["git", "rev-parse", x+"^{commit}"], text=True).strip()
            for x in sys.argv[1:]]
    if len(refs) not in (1, 2):
        raise SystemExit("Pass BASE [CANDIDATE] to compare source revisions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        expected = fixture(root)
        results = {"kernel":platform.release(), "python":sys.version, "cpu_set":sorted(os.sched_getaffinity(0)),
                   "input_sha256":hashlib.sha256((root/"window").read_bytes()).hexdigest(),
                   "bytes":(root/"window").stat().st_size,"revisions":refs,"runs":[[] for _ in refs]}
        for i, ref in enumerate(refs):
            (root/str(i)).write_bytes(subprocess.check_output(["git", "show", ref+":"+MODULE]))

        def run(i, mode):
            start = time.perf_counter()
            x = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "child", mode, str(i)],
                               cwd=tmp, capture_output=True, check=False)
            seconds = time.perf_counter()-start
            if x.returncode:
                raise SystemExit(x.stderr.decode())
            window = json.loads(x.stdout)["normal_window"]
            if window["counts"] != expected or window["alert_count"] != N:
                raise RuntimeError("counter mismatch")
            digest = hashlib.sha256(x.stdout).hexdigest()
            if digest != results.setdefault("output_sha256", digest):
                raise RuntimeError("report mismatch")
            lines = x.stderr.decode().splitlines()
            if mode == "profile":
                print(refs[i], *lines[:-1], sep="\n", file=sys.stderr, flush=True)
            if mode == "timed":
                results["runs"][i].append(dict(seconds=seconds, **json.loads(lines[-1])))

        for i in range(len(refs)):
            run(i, "warm")
            run(i, "profile")
        for j in range(6 if len(refs)==2 else 1):
            for i in (range(len(refs)) if j%2==0 else reversed(range(len(refs)))):
                run(i, "timed")
        for i in range(len(refs)):
            run(i, "cool")
        for arm in results["runs"]:
            dur = sorted(r["seconds"] for r in arm)
            print("p50/95/99/99.9", [dur[math.ceil(p*len(arm))-1] for p in (.5,.95,.99,.999)],
                  "median", statistics.median(dur), "peak KiB", max(r["rss_kib"] for r in arm), file=sys.stderr)
        print(json.dumps(results,indent=2))


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        child()
    else:
        main()
