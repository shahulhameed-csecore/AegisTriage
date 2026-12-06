import os
import time
from typing import Iterator


def _wait_for_file(filepath: str, interval: float) -> None:
    """Block until the target log file exists, polling every `interval` seconds."""
    if not os.path.exists(filepath):
        print(f"[WATCH] Waiting for log file '{filepath}' to appear...")
        while not os.path.exists(filepath):
            time.sleep(interval)


def tail_log_file(filepath: str, interval: float = 1.0, yield_idle: bool = False) -> Iterator[str | None]:
    """Yield newly appended lines from `filepath` without holding an open file handle between polls."""
    _wait_for_file(filepath, interval)
    last_pos = os.path.getsize(filepath)

    while True:
        try:
            current_size = os.path.getsize(filepath)
        except FileNotFoundError:
            print(f"[WATCH] Log file '{filepath}' disappeared (rotation in progress). Waiting...")
            _wait_for_file(filepath, interval)
            last_pos = 0
            continue

        if current_size < last_pos:
            print(f"[WATCH] Log rotation/truncation detected on '{filepath}'. Resetting offset to 0...")
            last_pos = 0

        if current_size > last_pos:
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    f.seek(last_pos)
                    new_lines = f.readlines()
                    last_pos = f.tell()
            except (FileNotFoundError, PermissionError, OSError):
                time.sleep(interval)
                continue

            for line in new_lines:
                yield line
        elif yield_idle:
            yield None

        time.sleep(interval)
