"""Exercise rtgen's normal CLI in isolated directories. Optional argument: binary directory."""
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SRC = Path(__file__).resolve().parents[1] / "src"
BIN = (Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else SRC)
RTGEN = BIN / ("rtgen.exe" if os.name == "nt" else "rtgen")
ENV = {**os.environ, "MIRAGE_JOB_DIR": '/nfs/job-149_test/',
       "SLURM_JOB_ID": "159", "SLURM_PROCID": "3", "SLURMD_NODENAME": "worker-test",
       "SLURM_CPUS_PER_TASK": "7"}
ENV.pop("MIRAGE_CAMPAIGN_ID", None)
FLAGS = ["--metrics-file", "metrics.prom", "--metrics-per-thread", "--metrics-interval", "1"]
WORKER = ["hashes_total", "reductions_total", "chains_started_total",
          "chains_completed_total", "hash_duration_seconds_total"]


def command(label, length, count, algorithm="sha256"):
    return [RTGEN, algorithm, "numeric", "1", "4", "0", str(length), str(count), label]


def run(path, cmd, success=True, env=ENV):
    p = subprocess.run(cmd, cwd=path, env=env, capture_output=True, text=True, timeout=60)
    assert (p.returncode == 0) == success, (cmd, p.stdout, p.stderr)
    return p


def read(path):
    body = path.read_text()
    assert body.endswith("\n")
    samples, types = {}, {}
    for line in body.splitlines():
        if line.startswith("# TYPE mirage_"):
            _, _, name, kind = line.split()
            name = name.removeprefix("mirage_")
            assert name not in types and kind == ("counter" if name.endswith("_total") else "gauge")
            types[name] = kind
            continue
        m = re.fullmatch(r'mirage_(\w+)\{(.+)\} ([0-9eE.+-]+)', line)
        assert m, line
        name, labels, value = m.groups()
        tid = re.search(r',thread="(\d+)"$', labels)
        key = (name, int(tid[1]) if tid else None)
        assert key not in samples and name in types and math.isfinite(float(value))
        samples[key] = float(value)
    assert ("run_active", None) in samples and ("run_success", None) in samples
    return samples


def total(samples, metric):
    return samples[metric, None]


def check_workers(samples, threads):
    for name in WORKER:
        assert math.isclose(sum(samples[name, i] for i in range(threads)), total(samples, name))
    assert total(samples, "chains_written_total") <= total(samples, "chains_completed_total")
    assert total(samples, "chains_completed_total") <= total(samples, "chains_started_total")
    assert total(samples, "reductions_total") <= total(samples, "hashes_total")


def regressions(d):
    cmd = command("reference", 9, 1100)
    run(d, cmd + ["--threads", "1", "--coverage", "--metrics-interval", "2"])
    assert not list(d.glob("*.prom"))
    ref = next(d.glob("*.rt"))
    cmd = command("measured", 9, 1100)
    run(d, cmd + ["--threads", "4", "--coverage", *FLAGS])
    table = next(d.glob("*measured.rt"))
    for suffix in ["", ".coverage.bin", ".hashed-coverage.bin"]:
        assert Path(str(ref) + suffix).read_bytes() == Path(str(table) + suffix).read_bytes()
    file = d / "metrics.prom"
    s = read(file)
    check_workers(s, 4)
    assert total(s, "hashes_total") == total(s, "reductions_total") == 8800
    assert total(s, "chains_written_total") == total(s, "chains_completed_total") == 1100
    assert total(s, "chains_started_total") == total(s, "chains_target") == 1100
    assert total(s, "chain_length") == 9 and total(s, "threads") == 4
    assert total(s, "run_active") == 0 and total(s, "run_success") == 1
    assert total(s, "hash_duration_seconds_total") > 0 and total(s, "elapsed_seconds") > 0
    assert 'node="worker-test",rank="3",algorithm="sha256"' in file.read_text()
    assert 'campaign_id="job-149_test",job_id="159"' in file.read_text()
    assert total(s, "slurm_cpus_per_task") == 7
    table.write_bytes(table.read_bytes()[:16 * 1024 + 7])
    run(d, cmd + FLAGS, env={**ENV, "MIRAGE_CAMPAIGN_ID": 'A"\\B\nC'})
    s = read(file)
    assert r'campaign_id="A\"\\B\nC"' in file.read_text()
    assert total(s, "chains_resumed") == 1024 and total(s, "chains_written_total") == 76
    assert total(s, "hashes_total") == 76 * 8 and table.read_bytes() == ref.read_bytes()
    run(d, cmd + ["--metrics-file", file.name])
    s = read(file)
    assert all(tid is None for _, tid in s)
    assert total(s, "chains_resumed") == 1100 and total(s, "hashes_total") == 0
    assert total(s, "run_success") == 1
    standalone = {k: v for k, v in os.environ.items() if not k.startswith(("SLURM", "MIRAGE"))}
    run(d, command("zero", 1, 3) + FLAGS, env=standalone)
    s = read(file)
    assert total(s, "hashes_total") == total(s, "reductions_total") == 0
    assert total(s, "chains_completed_total") == 3 and 'campaign_id="local-' in file.read_text()
    p = run(d, command("failed_export", 9, 1100) + ["--metrics-file", "missing/a.prom"])
    assert "Telemetry" in p.stderr and next(d.glob("*failed_export.rt")).read_bytes() == ref.read_bytes()
    run(d, cmd + ["--metrics-file", table.name])
    assert table.read_bytes() == ref.read_bytes()
    for args in [["--metrics-file"], ["--metrics-interval", "0"], ["--metrics-interval", "1.5"]]:
        run(d, cmd + args, success=False)
    if os.name == "nt" or Path("/dev/full").exists():
        bad = d / "sha256_numeric#1-4_0_2x3_full.rt"
        if os.name == "nt":
            import msvcrt
            with bad.open("wb") as held:
                msvcrt.locking(held.fileno(), msvcrt.LK_NBLCK, 48)
                run(d, command("full", 2, 3) + FLAGS, success=False)
        else:
            bad.symlink_to("/dev/full")
            run(d, command("full", 2, 3) + FLAGS, success=False)
        s = read(file)
        assert total(s, "chains_completed_total") == 3 and total(s, "chains_written_total") == 0
        assert total(s, "run_active") == total(s, "run_success") == 0
    print("Exact counts, labels, thread sums, identical tables/coverage, resume and export failure OK")


def interrupt(d):
    opts = {}
    stop = signal.SIGTERM
    if os.name == "nt":
        import ctypes
        # CTRL_BREAK targets this child's process group and requires a shared console.
        ctypes.windll.kernel32.AllocConsole()
        opts["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        stop = signal.CTRL_BREAK_EVENT
    metrics = d / "live.prom"
    cmd = command("live", 100000, 2, "argon2idm4t2p1") + [
        "--metrics-file", metrics.name, "--metrics-per-thread", "--metrics-interval", "1", "--threads", "2"]
    p = subprocess.Popen(cmd, cwd=d, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **opts)
    try:
        deadline = time.monotonic() + 20
        initial = False
        while time.monotonic() < deadline:
            if p.poll() is not None:
                raise RuntimeError(p.communicate())
            if metrics.exists():
                s = read(metrics)
                check_workers(s, 2)
                assert total(s, "run_active") == 1 and total(s, "chains_written_total") == 0
                initial |= total(s, "hashes_total") == 0
                if total(s, "hashes_total") > 0:
                    assert initial and total(s, "chains_started_total") == 2
                    assert total(s, "chains_completed_total") == 0
                    break
            time.sleep(.025)
        else:
            raise RuntimeError("no periodic snapshot within a chain")
        p.send_signal(stop)
        out, err = p.communicate(timeout=20)
        assert p.returncode == 128 + (signal.SIGBREAK if os.name == "nt" else stop), (p.returncode, out, err)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    s = read(metrics)
    check_workers(s, 2)
    assert total(s, "hashes_total") == total(s, "reductions_total") > 0
    assert total(s, "run_active") == total(s, "run_success") == 0
    assert not list(d.glob("*.tmp.*"))
    print("Initial, periodic and interrupted snapshots during unfinished Argon2id chains OK")


def tools(d):
    rtsort = BIN / ("rtsort.exe" if os.name == "nt" else "rtsort")
    rcrack = BIN / ("rcrack.exe" if os.name == "nt" else "rcrack")
    cmd = command("sortable", 9, 500)
    run(d, cmd)
    table = next(d.glob("*sortable.rt"))
    run(d, [str(rtsort), str(table), "--metrics-file", "sort.prom", "--metrics-interval", "1"], env=ENV)
    s = read(d / "sort.prom")
    for name in ("records_input", "records_remaining", "records_resumed", "records_processed_total",
                 "records_published_total", "merge_runs_remaining", "threads_used"):
        assert (name, None) in s, name
    assert total(s, "records_input") == 500
    assert total(s, "records_processed_total") == 500
    assert total(s, "records_published_total") == 500
    assert total(s, "records_remaining") == 0
    assert total(s, "run_active") == 0 and total(s, "run_success") == 1
    assert 'algorithm="sha256"' in (d / "sort.prom").read_text()
    import hashlib
    digest = hashlib.sha256(b"99999").hexdigest()
    (d / "hash.txt").write_text(digest + "\n")
    run(d, [str(rcrack), table.name, "-l", "hash.txt", "--metrics-file", "crack.prom", "--metrics-interval", "1"], env=ENV)
    s = read(d / "crack.prom")
    for name in ("lookup_hashes_total", "targets_total", "targets_found_total", "false_alarms_total"):
        assert (name, None) in s, name
    assert total(s, "targets_total") == 1
    assert total(s, "targets_found_total") == 0
    assert total(s, "lookup_hashes_total") > 0
    assert total(s, "run_active") == 0 and total(s, "run_success") == 1
    print("rtsort/rcrack Prometheus snapshots OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        shutil.copyfile(SRC / "charset.txt", directory / "charset.txt")
        regressions(directory)
        tools(directory)
        interrupt(directory)
