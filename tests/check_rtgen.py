"""Black-box checks for rtgen. All tables and sidecars are temporary."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


SRC = Path(__file__).resolve().parents[1] / "src"
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else SRC
RTGEN = BIN / ("rtgen.exe" if os.name == "nt" else "rtgen")
BASELINE = "argon2idm4t2p1"
CAMPAIGN = "argon2idm256t6p1"
CUSTOM = ["--argon2-m", "4096", "--argon2-t", "2", "--argon2-p", "1"]
# Independent raw Argon2id v19 digests from libsodium in deterministic start order.
DIGESTS = {
    BASELINE: [
        "f7cb911da9a574595333cf427886e6812f55d9a9d74261ec19d8192f986cd5be",
        "fdcba6a5fe6b3da441373055681e8c76ed4254626ac062f007faec878a5bd7aa",
    ],
    CAMPAIGN: [
        "7ce3787cba8657955cbce22f1fc0f49648f575e6ba9bc3c4938c105b2ca0636a",
        "78335d5c824f666cb86aad3a7c37dee3eef33aa0841f42f26cc4cd88567e9c0d",
        "46782ec436fdaef25b16e211b5a4319aec55c704e7d956ab0824acc8b75f337a",
        "6463b8820c5a9796bc89a62cd2805d96f7feaba039ca16a376c6e4b514be5c45",
    ],
}


def run(directory, args, *, error=None):
    log = directory / "run.json"
    log.unlink(missing_ok=True)
    result = subprocess.run([RTGEN, *args, "--metrics-json", log.name], cwd=directory,
                            capture_output=True, text=True, timeout=180)
    if (result.returncode == 0) != (error is None):
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    if error is not None and error not in result.stderr:
        raise AssertionError((args, result.stderr))
    data = json.loads(log.read_bytes())
    assert data["exit_code"] == result.returncode
    assert data["status"] == ("success" if error is None else "error")
    return data


def generation(directory, algorithm, options, digests):
    expected = []
    for start, digest in zip([8, 5, 2, 9], digests):
        end = int.from_bytes(digest[:8], sys.byteorder) % 10
        expected.append((start, end))
    count = len(expected)
    thread_counts = (1, 2, 4) if algorithm == CAMPAIGN else (1, 2)
    occupied = []
    for threads in thread_counts:
        label = f"t{threads}"
        args = [algorithm, "numeric", "1", "1", "0", "2", str(count), label,
                "--coverage", "--threads", str(threads), *options]
        counts = run(directory, args)["counters"]
        assert counts["hashes"] == counts["reductions"] == counts["chains_written"] == count
        assert 1 <= counts["generation_threads_used"] <= threads
        occupied.append(counts["generation_threads_used"])
        table = directory / f"{algorithm}_numeric#1-1_0_2x{count}_{label}.rt"
        assert list(struct.iter_unpack("=QQ", table.read_bytes())) == expected
        for suffix, indices in [
                (".coverage.bin", {i for record in expected for i in record}),
                (".hashed-coverage.bin", {start for start, _ in expected})]:
            mask = sum(1 << i for i in indices)
            assert Path(str(table) + suffix).read_bytes() == mask.to_bytes(2, "little")
        counts = run(directory, [*args, "--resume"])["counters"]
        assert counts["generation_threads_used"] == counts["hashes"] == counts["chains_written"] == 0
    print(f"{algorithm}: records and coverage match independent vectors, occupied worker slots {occupied}")


def checkpoint(directory):
    args = ["sha256", "numeric", "1", "1", "0", "3", "10", "checkpoint", "--threads", "4"]
    table = directory / "sha256_numeric#1-1_0_3x10_checkpoint.rt"
    seal = Path(str(table) + ".integrity")
    run(directory, args)
    original, manifest = table.read_bytes(), seal.read_bytes()
    seal.unlink()
    bad = bytearray(original)
    start, end = struct.unpack_from("=QQ", bad)
    struct.pack_into("=QQ", bad, 0, start, (end + 1) % 10)
    table.write_bytes(bad)
    run(directory, [*args, "--resume"], error="invalid endpoint")
    assert table.read_bytes() == bad and not seal.exists()
    table.write_bytes(original)
    counts = run(directory, [*args, "--resume"])["counters"]
    assert counts["resume_validation_hashes"] == 20 and counts["chains_written"] == 0
    assert seal.read_bytes() == manifest
    table.write_bytes(original[:16 * 3 + 7])
    counts = run(directory, [*args, "--resume"])["counters"]
    assert counts["chains_resumed"] == 3 and counts["chains_written"] == 7
    assert table.read_bytes() == original and seal.read_bytes() == manifest
    print("Checkpoint: corrupt endpoint rejected, missing seal and partial last record recovered")


def parallel_generation(directory):
    two_lanes = ["--argon2-m", "64", "--argon2-t", "3", "--argon2-p", "2"]
    for algorithm, options in [("sha256", []), (BASELINE, []), ("argon2id", two_lanes)]:
        reference = None
        occupied = []
        for threads in (1, 2, 4):
            label = f"parallel{threads}"
            args = [algorithm, "numeric", "1", "2", "0", "7", "64", label, "--coverage",
                    "--threads", str(threads), *options]
            data = run(directory, args)
            if algorithm == "argon2id":
                assert data["parameters"]["argon2_p"] == "2"
            counts = data["counters"]
            used = counts["generation_threads_used"]
            assert 1 <= used <= threads
            assert counts["hashes"] == counts["reductions"] == 64 * 6
            assert counts["chains_written"] == counts["chains_completed"] == 64
            table = directory / f"{algorithm}_numeric#1-2_0_7x64_{label}.rt"
            files = [Path(str(table) + ext).read_bytes() for ext in
                     ("", ".coverage.bin", ".hashed-coverage.bin", ".integrity")]
            if reference is None:
                reference = files
            assert files == reference
            occupied.append(used)
        print(f"{algorithm}: identical at 1/2/4 threads, occupied worker slots {occupied}")


def sealed_legacy_profile(directory):
    table = directory / f"{BASELINE}_numeric#1-1_0_2x2_t1.rt"
    metadata = Path(str(table) + ".argon2")
    seal = Path(str(table) + ".integrity")
    # A legacy table can acquire an integrity manifest before it has a profile sidecar.
    digest = hashlib.sha256(metadata.read_bytes()).hexdigest().encode()
    before = seal.read_bytes()
    assert before.count(digest) == 1
    metadata.unlink()
    legacy = before.replace(digest, b"-")
    seal.write_bytes(legacy)
    run(directory, [BASELINE, "numeric", "1", "1", "0", "2", "2", "t1", "--resume"])
    assert seal.read_bytes() == legacy and not metadata.exists()


def interrupted_coverage_publication(directory):
    args = ["sha256", "numeric", "1", "1", "0", "3", "10", "upgrade"]
    table = directory / "sha256_numeric#1-1_0_3x10_upgrade.rt"
    seal = Path(str(table) + ".integrity")
    visited = Path(str(table) + ".coverage.bin")
    hashed = Path(str(table) + ".hashed-coverage.bin")
    run(directory, args)
    original, before = table.read_bytes(), seal.read_bytes()
    resume = [*args, "--resume", "--coverage"]
    run(directory, resume)
    after = seal.read_bytes()
    v, h = visited.read_bytes(), hashed.read_bytes()
    # Replace only the final field, even when both sets of visited positions are equal.
    middle = after.rsplit(b"\n", 2)[0] + b"\n-\n"
    for journal, has_v, has_h in [(before + b"or\n" + middle, False, False),
                                  (before + b"or\n" + middle, True, False),
                                  (middle + b"or\n" + after, True, False),
                                  (middle + b"or\n" + after, True, True)]:
        if not has_v:
            visited.unlink()
        if not has_h:
            hashed.unlink()
        seal.write_bytes(journal)
        run(directory, resume)
        assert table.read_bytes() == original and seal.read_bytes() == after
        assert visited.read_bytes() == v and hashed.read_bytes() == h
    print("Coverage publication resumed on each side of both bitmap renames")


def benchmark(directory):
    for algorithm, options in [("sha256", []), (BASELINE, []), ("argon2id", CUSTOM)]:
        for repetitions, threads in [(7, 1), (7, 2), (7, 4), (1, 4)]:
            data = run(directory, [algorithm, "numeric", "1", "1", "0", "-bench", str(repetitions),
                                   "--threads", str(threads), *options])
            assert data["counters"]["benchmark_workers"] == min(threads, repetitions)
            assert data["counters"]["hashes"] == data["throughput"]["count"] == 2 * repetitions
            assert data["counters"]["reductions"] == repetitions
            assert all(data["measurements"][phase] > 0 for phase in ("hash_seconds", "step_seconds"))
    campaign = run(directory, [CAMPAIGN, "numeric", "1", "1", "0", "-bench", "2", "--threads", "2"])
    assert campaign["counters"]["benchmark_workers"] == campaign["counters"]["reductions"] == 2
    assert campaign["counters"]["hashes"] == 4
    print("Benchmark: uneven partitions and more requested workers than repetitions")


def rejected_inputs(directory):
    # 26^5 bits per bitmap. Six bitmaps fit in 32 MiB at merge time. During
    # hashing, four bitmaps plus two 14 MiB Argon2 matrices exceed that cap.
    args = ["argon2id", "loweralpha", "5", "5", "0", "2", "2", "budget",
            "--threads", "2", "--coverage", "--memory-limit", "32",
            "--argon2-m", "14336", "--argon2-t", "1", "--argon2-p", "1"]
    run(directory, args, error="working set exceeds --memory-limit")
    assert not list(directory.glob("*budget.rt")) and not list(directory.glob("*budget.rt.argon2"))
    args = ["sha256", "numeric", "1", "1", "0", "2", "2", "invalid"]
    for value in ("+1", " 1", "1x", "-1", "18446744073709551616"):
        run(directory, [*args, "--start-chain", value], error="Invalid start-chain")
    run(directory, [*args, "--start-chain", "0", "--start-chain", "1"], error="Invalid start-chain")
    run(directory, [*args[:-1], "../invalid"], error="filename component")
    print("Combined memory budget and malformed generation arguments rejected before output")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        shutil.copyfile(SRC / "charset.txt", directory / "charset.txt")
        generation(directory, "sha256", [], [hashlib.sha256(s).digest() for s in (b"8", b"5")])
        for name, options, profile in [(BASELINE, [], BASELINE), ("argon2id", CUSTOM, BASELINE),
                                       (CAMPAIGN, [], CAMPAIGN)]:
            generation(directory, name, options, [bytes.fromhex(d) for d in DIGESTS[profile]])
        checkpoint(directory)
        sealed_legacy_profile(directory)
        interrupted_coverage_publication(directory)
        parallel_generation(directory)
        benchmark(directory)
        rejected_inputs(directory)
