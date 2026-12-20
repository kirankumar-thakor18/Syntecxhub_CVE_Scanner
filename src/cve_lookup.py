"""CVE lookup using local JSON signatures with optional NVD API v2.0 fallback."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class CVEMatch:
    cve_id: str
    product: str
    version: str
    severity: str
    cvss: Optional[float]
    description: str
    triage_note: str
    source: str  # "local" or "nvd"


def load_local_cves(db_path: Path) -> List[dict]:
    """Load local CVE signature records from JSON."""
    if not db_path.exists():
        return []
    with db_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, list) else []


def lookup_local_cves(
    product: Optional[str],
    version: Optional[str],
    db_path: Path,
) -> List[CVEMatch]:
    """Match detected product/version against local signatures."""
    if not product or not version:
        return []

    prod_norm = product.strip().lower()
    ver_norm = version.strip().lower()
    records = load_local_cves(db_path)
    matches: List[CVEMatch] = []

    for item in records:
        rec_prod = str(item.get("product", "")).strip().lower()
        affected = [str(v).strip().lower() for v in item.get("affected_versions", [])]
        if rec_prod == prod_norm and ver_norm in affected:
            matches.append(
                CVEMatch(
                    cve_id=str(item.get("cve_id", "UNKNOWN")),
                    product=prod_norm,
                    version=version,
                    severity=str(item.get("severity", "UNKNOWN")).upper(),
                    cvss=item.get("cvss"),
                    description=str(item.get("description", "")),
                    triage_note=str(item.get("triage_note", "Verify patch status and exposure.")),
                    source="local",
                )
            )
    return matches


def lookup_nvd_cves(
    product: Optional[str],
    version: Optional[str],
    timeout: float = 4.0,
    max_results: int = 3,
) -> List[CVEMatch]:
    """Optionally query NVD API v2.0 by keyword; returns [] safely on network errors."""
    if not product or not version:
        return []

    query = urllib.parse.urlencode(
        {
            "keywordSearch": f"{product} {version}",
            "resultsPerPage": max_results,
        }
    )
    url = f"{NVD_API_URL}?{query}"
    req = urllib.request.Request(url, headers={"User-Agent": "Syntecxhub-CVE-Scanner/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return []

    matches: List[CVEMatch] = []
    for vuln in payload.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")
        descriptions = cve.get("descriptions", [])
        desc = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        )

        metrics = cve.get("metrics", {})
        severity = "UNKNOWN"
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            items = metrics.get(key)
            if items:
                data = items[0].get("cvssData", {})
                score = data.get("baseScore")
                severity = (
                    items[0].get("baseSeverity")
                    or data.get("baseSeverity")
                    or severity
                ).upper()
                break

        matches.append(
            CVEMatch(
                cve_id=cve_id,
                product=product.lower(),
                version=version,
                severity=severity,
                cvss=score,
                description=desc[:240],
                triage_note="Confirm exact CPE range & OS vendor backports before flagging as true positive.",
                source="nvd",
            )
        )
    return matches


def find_cves(
    product: Optional[str],
    version: Optional[str],
    db_path: Path,
    use_nvd: bool = False,
) -> List[CVEMatch]:
    """Combine local signature matches and optional NVD API results (deduplicated)."""
    results = lookup_local_cves(product, version, db_path)
    seen = {m.cve_id for m in results}

    if use_nvd:
        for match in lookup_nvd_cves(product, version):
            if match.cve_id not in seen:
                results.append(match)
                seen.add(match.cve_id)

    return results