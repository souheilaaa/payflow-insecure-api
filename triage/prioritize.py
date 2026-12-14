#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    
    findings = []

    # 1) Rapport JSON de Trivy (le cas normal)
    if trivy_json_path.exists():
        data = json.loads(trivy_json_path.read_text(encoding="utf-8"))
        for result in data.get("Results") or []:
            for v in result.get("Vulnerabilities") or []:
                cvss = 0.0
                for source in (v.get("CVSS") or {}).values():
                    if source.get("V3Score"):
                        cvss = float(source["V3Score"])
                        break
                findings.append({
                    "cve_id": v["VulnerabilityID"],
                    "package": v["PkgName"],
                    "installed_version": v.get("InstalledVersion", "?"),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": v.get("Severity", "LOW").upper(),
                    "cvss_score": cvss,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                })
        return findings

    # 2) Sinon, rapport SARIF
    if trivy_sarif_path.exists():
        data = json.loads(trivy_sarif_path.read_text(encoding="utf-8"))
        for run in data.get("runs", []):
            rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
            for res in run.get("results", []):
                tags = rules.get(res["ruleId"], {}).get("properties", {}).get("tags", [])
                severity = next((t.upper() for t in tags if t.upper() in SEVERITY_SCORES), "LOW")
                findings.append({
                    "cve_id": res["ruleId"],
                    "package": "?",
                    "installed_version": "?",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": severity,
                    "cvss_score": 0.0,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                })
        return findings

    raise FileNotFoundError("Aucun rapport Trivy trouvé dans triage/")


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx =ASSET_CONTEXT_SCORES.get(vuln["asset_context"], 1)
    sev = SEVERITY_SCORES.get(vuln["severity"].upper(), 1)
    exp = EXPLOITABILITY_SCORES.get(vuln["exploitability"], 1)
    score = ctx * sev * exp

    if score >= 18:
        priority, sla = "P0", "< 24h"
    elif score >= 12:
        priority, sla = "P1", "7 jours"
    elif score >= 6:
        priority, sla = "P2", "30 jours"
    elif score >= 2:
        priority, sla = "P3", "90 jours"
    else:
        priority, sla = "P4", "Clôturé (faux positif / non atteignable)"

    return {**vuln, "calcul": f"{ctx}×{sev}×{exp}", "score": score,
            "priority": priority, "sla": sla}


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    def count(results, p):
        return sum(1 for r in results if r["priority"] == p)

    def table(results):
        rows = ["| # | Priorité | Score | Calcul | CVE | Paquet | Version | CVSS | Exploitabilité | SLA |",
                "|---|---|---|---|---|---|---|---|---|---|"]
        for i, r in enumerate(results, 1):
            rows.append(f"| {i} | **{r['priority']}** | {r['score']} | {r['calcul']} | {r['cve_id']} "
                        f"| {r['package']} | {r['installed_version']} | {r['cvss_score']} "
                        f"| {r['exploitability']} | {r['sla']} |")
        return rows

    lines = ["# Rapport de priorisation P0-P4 — PayFlow", "",
             "Score = Contexte (1-3) × Sévérité (1-3) × Exploitabilité (0-3)", "",
             "## 1. Comparaison des priorités", "",
             "| Priorité | Mock enrichi | Trivy réel |", "|---|---|---|"]
    for p in ["P0", "P1", "P2", "P3", "P4"]:
        lines.append(f"| {p} | {count(mock_results, p)} | {count(trivy_results, p)} |")
    lines += ["", "## 2. Classement — Mock enrichi (`vuln_export.json`)", ""] + table(mock_results)
    lines += ["", "## 3. Classement — Trivy réel (`trivy_initial_report.json`)", ""] + table(trivy_results)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
