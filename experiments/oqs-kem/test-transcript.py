"""Check exact layout refusals at the standalone Botan driver's fd 3."""
import os
import random
import subprocess
import sys

rng = random.Random(3131)
for _ in range(32):
    sample = b"count = 0\nseed = " + bytes(65 + rng.randrange(6) for _ in range(rng.randrange(96)))
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, sample)
        os.close(write_fd)
        # The POSIX shell duplicates the inherited pipe descriptor onto fd 3.
        run = subprocess.run(
            ["sh", "-c", f'exec "$1" FrodoKEM-1344-AES 3<&{read_fd}', "kat-test", sys.argv[1]],
            pass_fds=(read_fd,), capture_output=True,
        )
    finally:
        os.close(read_fd)
    if run.returncode != 1 or run.stdout or b"Invalid synthetic transcript" not in run.stderr:
        raise SystemExit("truncated input was not refused as expected")
print("32 deterministic truncation cases refused")
