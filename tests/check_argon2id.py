"""Check both MIRAGE profiles using temporary tables and independent test vectors."""

import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).resolve().parents[1] / "src"
BIN = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else SOURCE
PROFILES = {
    "argon2idm4t2p1": "f7cb911da9a574595333cf427886e6812f55d9a9d74261ec19d8192f986cd5be",
    "argon2idm256t6p1": "7ce3787cba8657955cbce22f1fc0f49648f575e6ba9bc3c4938c105b2ca0636a",
}


def run(directory, command, *args, success=True):
    executable = BIN / (command + (".exe" if os.name == "nt" else ""))
    result = subprocess.run([executable, *args], cwd=directory, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    if (result.returncode == 0) != success:
        raise RuntimeError(f"{command} {args} exited {result.returncode}\n{result.stdout}")
    return result.stdout


def require(text, fragment):
    if fragment not in text:
        raise RuntimeError(f"Missing {fragment!r} in:\n{text}")


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    shutil.copyfile(SOURCE / "charset.txt", directory / "charset.txt")
    (directory / "controls.txt").write_text("8\n5\n0\n", encoding="ascii")
    for profile, expected in PROFILES.items():
        # With the current seed the two chains start at 8 and 5, and hash one digit each.
        table = directory / f"{profile}_numeric#1-1_0_2x2_check.rt"
        run(directory, "rtgen", profile, "numeric", "1", "1", "0", "2", "2", "check")
        raw = table.read_bytes()
        if len(raw) != 32:
            raise RuntimeError(f"{profile}: expected two table records")
        require(run(directory, "rtdump", table.name, "0"), expected)
        run(directory, "rtsort", table.name)
        records = list(struct.iter_unpack("=QQ", table.read_bytes()))
        if sorted(records, key=lambda record: record[1]) != records:
            raise RuntimeError(f"{profile}: endpoints out of order")
        if profile == "argon2idm4t2p1":
            require(run(directory, "rcrack", table.name, "-h", expected), f"{expected}  8  hex:38")
        else:
            bench = run(directory, "rtgen", profile, "numeric", "1", "1", "0", "-bench", "1")
            rates = re.findall(r"(?:hash|step) speed: ([0-9]+\.[0-9]+) / s", bench)
            if len(rates) != 2 or any(float(rate) <= 0 for rate in rates):
                raise RuntimeError(f"Invalid rates for {profile}: {bench}")
            evaluation = run(directory, "rcrack", table.name, "--test-plains", "controls.txt")
            require(evaluation, "verified recovery: 2 of 3 (66.67%)")
            require(evaluation, "total false alarm:")
            run(directory, "rcrack", table.name, "-h", expected, success=False)
            table.write_bytes(b"")
            run(directory, "rcrack", table.name, "--test-plains", "controls.txt", success=False)
        print(f"{profile}: generation, digest, sort and lookup OK")
    run(directory, "rtgen", "missing-profile", "numeric", "1", "1", "0", "2", "2",
        "invalid", success=False)
