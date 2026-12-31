from __future__ import annotations

from typing import Any


CVE_READY_MIN = 70


def build_findings(techs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for tech in techs:
        source = tech.get("source") or "observed"
        version = tech.get("version")
        version_confidence = int(tech.get("version_confidence") or 0)
        cve_ready = (
            source == "observed"
            and bool(version)
            and version_confidence >= CVE_READY_MIN
        )
        findings.append(
            {
                "name": tech.get("name"),
                "version": version,
                "cpe": tech.get("cpe"),
                "website": tech.get("website"),
                "categories": tech.get("categories") or [],
                "confidence": tech.get("confidence"),
                "source": source,
                "version_source": tech.get("version_source"),
                "version_confidence": version_confidence or None,
                "cve_ready": cve_ready,
                "evidence": tech.get("evidence") or [],
            }
        )
    findings.sort(key=lambda item: (not item["cve_ready"], item["source"] != "observed", (item["name"] or "").lower()))
    return findings


def cve_payload(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    payload = []
    for item in findings:
        if not item.get("cve_ready"):
            continue
        payload.append(
            {
                "name": item["name"],
                "version": item["version"],
                "cpe": item.get("cpe"),
                "confidence": item.get("confidence"),
                "version_confidence": item.get("version_confidence"),
                "version_source": item.get("version_source"),
            }
        )
    return payload
