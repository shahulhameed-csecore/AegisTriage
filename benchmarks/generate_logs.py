import hashlib
import os
import random

OUTPUT_PATH = os.path.join(os.path.dirname(__file__), "test_events.log")


def _build_private_ip_lines(count: int = 250) -> list[str]:
    """Generate `count` deterministic RFC 1918 private IP log lines."""
    lines: list[str] = []
    for i in range(count):
        bucket = i % 3
        if bucket == 0:
            ip = f"10.{(i // 250) % 256}.{(i // 10) % 256}.{(i % 250) + 1}"
        elif bucket == 1:
            ip = f"172.{16 + (i % 16)}.{(i // 16) % 256}.{(i % 250) + 1}"
        else:
            ip = f"192.168.{(i // 250) % 256}.{(i % 250) + 1}"
        lines.append(
            f'{{"rule": {{"id": "5710", "description": "Internal auth check"}}, "data": {{"srcip": "{ip}"}}}}'
        )
    return lines


def _build_public_ioc_lines(unique_count: int = 100, duplicate_count: int = 450) -> list[str]:
    """Generate `unique_count` unique public IOC lines plus `duplicate_count` duplicates."""
    unique_lines: list[str] = []
    for i in range(unique_count):
        if i < 60:
            # Public IPv4s in 198.51.100.x / 203.0.113.x / 185.220.x.x ranges (non-RFC1918)
            ip = f"185.220.{(i // 200) + 1}.{(i % 200) + 1}"
            unique_lines.append(
                f'{{"rule": {{"id": "5712", "description": "SSHD brute force"}}, "data": {{"srcip": "{ip}"}}}}'
            )
        elif i < 80:
            digest = hashlib.sha256(f"benchmark-malware-sample-{i}".encode("utf-8")).hexdigest()
            unique_lines.append(
                f'{{"rule": {{"id": "554", "description": "FIM hash alert"}}, "data": {{"sha256": "{digest}"}}}}'
            )
        else:
            domain = f"c2-beacon-{i:03d}.threat-bench.xyz"
            unique_lines.append(
                f'{{"rule": {{"id": "87101", "description": "Outbound beacon"}}, "data": {{"url": "https://{domain}/api/v1/ping"}}}}'
            )

    rng = random.Random(42)
    duplicate_lines = [rng.choice(unique_lines) for _ in range(duplicate_count)]
    return unique_lines + duplicate_lines


def _build_benign_noise_lines(count: int = 200) -> list[str]:
    """Generate `count` benign noise lines containing no public IOCs."""
    templates = [
        '{{"rule": {{"id": "1001", "description": "Service healthcheck OK"}}, "host": "localhost"}}',
        '{{"rule": {{"id": "1002", "description": "mDNS discovery"}}, "host": "printer-01.local"}}',
        '{{"rule": {{"id": "1003", "description": "Internal repo sync"}}, "url": "https://github.com/org/repo"}}',
        '{{"rule": {{"id": "1004", "description": "Schema validation"}}, "url": "https://schema.org/Thing"}}',
    ]
    return [templates[i % len(templates)] for i in range(count)]


def generate_logs(output_path: str = OUTPUT_PATH) -> str:
    """Create a deterministic 1,000-line benchmark log file."""
    lines = (
        _build_private_ip_lines(250)
        + _build_public_ioc_lines(100, 450)
        + _build_benign_noise_lines(200)
    )
    rng = random.Random(42)
    rng.shuffle(lines)

    with open(output_path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")

    return output_path


if __name__ == "__main__":
    path = generate_logs()
    print(f"Generated 1000 deterministic log lines at: {path}")
