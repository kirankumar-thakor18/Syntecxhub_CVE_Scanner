"""CLI entry point for the Syntecxhub Vulnerability / CVE Scanner."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict, List

from src.banner_grabber import DEFAULT_PORTS, grab_banner
from src.cve_lookup import CVEMatch, find_cves
from src.reporter import (
    build_report_payload,
    print_terminal_report,
    save_json_report,
    save_markdown_report,
)


def parse_ports(raw_ports: str) -> List[int]:
    """Parse comma-separated ports or ranges (e.g., '22,80,8000-8002')."""
    ports: List[int] = []
    for token in raw_ports.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            ports.extend(range(min(start, end), max(start, end) + 1))
        else:
            ports.append(int(part))
    return sorted({p for p in ports if 1 <= p <= 65535})


def main() -> int:
    parser = argparse.ArgumentParser(description="Lightweight service banner & CVE triage scanner.")
    parser.add_argument("--target", required=True, help="Authorized target host or IP (e.g., 127.0.0.1)")
    parser.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_PORTS), help="Ports or ranges")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds")
    parser.add_argument("--db", default="data/known_cves.json", help="Path to local CVE signatures JSON")
    parser.add_argument("--use-nvd", action="store_true", help="Also query NVD API v2.0 (best-effort)")
    parser.add_argument("--json-out", default="", help="Optional path to save JSON report")
    parser.add_argument("--md-out", default="", help="Optional path to save Markdown report")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you have explicit authorization to scan the target",
    )
    args = parser.parse_args()

    if not args.authorized:
        print("Refusing to scan: pass --authorized after confirming permission for the target.")
        return 2

    ports = parse_ports(args.ports)
    db_path = Path(args.db)

    observations = [grab_banner(args.target, port, timeout=args.timeout) for port in ports]
    findings: Dict[int, List[CVEMatch]] = {}

    for obs in observations:
        if obs.state == "open" and obs.product and obs.version:
            matches = find_cves(obs.product, obs.version, db_path=db_path, use_nvd=args.use_nvd)
            if matches:
                findings[obs.port] = matches

    print_terminal_report(args.target, observations, findings)

    payload = build_report_payload(args.target, observations, findings)
    if args.json_out:
        save_json_report(Path(args.json_out), payload)
        print(f"Saved JSON report: {args.json_out}")
    if args.md_out:
        save_markdown_report(Path(args.md_out), payload)
        print(f"Saved Markdown report: {args.md_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())