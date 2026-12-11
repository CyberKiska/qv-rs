"""Reproduce the liboqs 0.17.0 release's test_kat_all for the research sets."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: verify-kats.py LIBOQS_SOURCE LIBOQS_BUILD")

source, build = map(Path, sys.argv[1:])
pins = json.loads((source / "tests/KATs/kem/kats.json").read_bytes())
for name in ["HQC-1", "HQC-3", "HQC-5", "FrodoKEM-1344-AES", "FrodoKEM-1344-SHAKE"]:
    # The synthetic public fixture includes secret fields. Keep it on a pipe.
    result = subprocess.run(
        [build / "tests/kat_kem", name, "--all"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
    )
    transcript = result.stdout.replace(b"\r\n", b"\n")
    count = sum(line.startswith(b"count = ") for line in transcript.splitlines())
    expected = pins[name]["all"]
    if count != 100 or hashlib.sha256(transcript).hexdigest() != expected:
        raise SystemExit(f"{name}: release KAT mismatch")
    if hashlib.sha256(transcript + b"\x01").hexdigest() == expected:
        raise SystemExit(f"{name}: altered-transcript control failed")
    print(name, count, expected)
