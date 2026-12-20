"""Terminal, JSON, and Markdown reporting for CVE scan results."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from src.banner_grabber import ServiceObservation
from src.cve_lookup import CVEMatch


def build_report_payload(
    target: str,
    observations: List[ServiceObservation],
    findings: Dict[int, List[CVEMatch]],
) -> dict:
    """Build a serializable report dictionary."""
    open_ports = [o for o in observations if o.state == "open"]
    total_cves = sum(len(v) for v in findings.values())
    return {
        "target": target,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "ports_scanned": len(observations),
            "open_ports": len(open_ports),
            "cve_matches": total_cves,
        },
        "observations": [asdict(o) for o in observations],
        "findings": {
            str(port): [asdict(m) for m in matches]
            for port, matches in findings.items()
        },
    }


def print_terminal_report(
    target: str,
    observations: List[ServiceObservation],
    findings: Dict[int, List[CVEMatch]],
) -> None:
    """Print a concise triage report to stdout."""
    print(f"\n=== CVE Scan Report: {target} ===")
    for obs in observations:
        svc = f"{obs.product} {obs.version}" if obs.product and obs.version else "unknown"
        print(f"[{obs.state.upper()}] Port {obs.port} | Service: {svc}")
        if obs.banner:
            print(f"  Banner: {obs.banner}")
        for match in findings.get(obs.port, []):
            score = f"CVSS {match.cvss}" if match.cvss is not None else "CVSS N/A"
            print(f"  -> {match.cve_id} ({match.severity}, {score}, {match.source})")
            print(f"     Triage: {match.triage_note}")

    payload = build_report_payload(target, observations, findings)
    summary = payload["summary"]
    print(
        f"\nSummary: {summary['open_ports']}/{summary['ports_scanned']} open ports, "
        f"{summary['cve_matches']} CVE match(es)."
    )


def save_json_report(path: Path, payload: dict) -> None:
    """Write report payload as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def save_markdown_report(path: Path, payload: dict) -> None:
    """Write a readable Markdown triage summary."""
    path.parent.mkdir(parents=True, exist_ok=True)
    summary = payload["summary"]
    lines = [
        f"# CVE Scan Report — {payload['target']}",
        "",
        f"- Generated (UTC): {payload['generated_at_utc']}",
        f"- Open Ports: {summary['open_ports']} / {summary['ports_scanned']}",
        f"- CVE Matches: {summary['cve_matches']}",
        "",
        "## Findings",
    ]
    findings = payload["findings"]
    if not findings:
        lines.append("No CVE matches recorded.")
    else:
        for port, matches in findings.items():
            lines.append(f"### Port {port}")
            for m in matches:
                lines.append(f"- **{m['cve_id']}** ({m['severity']}) — {m['description']}")
                lines.append(f"  - Triage note: {m['triage_note']}")
    with path.open("w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")