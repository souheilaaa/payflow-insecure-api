# Rapport de priorisation P0-P4 — PayFlow

Score = Contexte (1-3) × Sévérité (1-3) × Exploitabilité (0-3)

## 1. Comparaison des priorités

| Priorité | Mock enrichi | Trivy réel |
|---|---|---|
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

## 2. Classement — Mock enrichi (`vuln_export.json`)

| # | Priorité | Score | Calcul | CVE | Paquet | Version | CVSS | Exploitabilité | SLA |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **P0** | 27 | 3×3×3 | CVE-2024-24762 | python-multipart | 0.0.6 | 9.1 | CISA_KEV_EXPLOITED | < 24h |
| 2 | **P0** | 18 | 3×2×3 | CVE-2024-47874 | starlette | 0.35.1 | 8.7 | CISA_KEV_EXPLOITED | < 24h |
| 3 | **P1** | 12 | 2×3×2 | CVE-2024-37891 | urllib3 | 1.26.16 | 9.0 | PUBLIC_POC | 7 jours |
| 4 | **P1** | 12 | 3×2×2 | CVE-2024-34064 | jinja2 | 3.1.2 | 7.5 | PUBLIC_POC | 7 jours |
| 5 | **P2** | 8 | 2×2×2 | CVE-2023-45803 | urllib3 | 1.26.16 | 7.1 | PUBLIC_POC | 30 jours |
| 6 | **P2** | 6 | 3×2×1 | CVE-2024-35195 | requests | 2.31.0 | 7.4 | NO_KNOWN_EXPLOIT | 30 jours |
| 7 | **P3** | 4 | 1×2×2 | CVE-2024-22195 | jinja2 | 3.1.2 | 7.2 | PUBLIC_POC | 90 jours |
| 8 | **P3** | 4 | 2×1×2 | CVE-2024-53981 | python-multipart | 0.0.6 | 5.3 | PUBLIC_POC | 90 jours |
| 9 | **P3** | 2 | 1×2×1 | CVE-2023-43804 | urllib3 | 1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 90 jours |
| 10 | **P4** | 1 | 1×1×1 | CVE-2024-47081 | requests | 2.31.0 | 3.7 | NO_KNOWN_EXPLOIT | Clôturé (faux positif / non atteignable) |
| 11 | **P4** | 0 | 3×3×0 | CVE-2024-3094 | xz-utils | 5.6.0 | 10.0 | UNREACHABLE | Clôturé (faux positif / non atteignable) |
| 12 | **P4** | 0 | 2×3×0 | CVE-2023-35116 | jackson-databind | 2.14.0 | 9.8 | UNREACHABLE | Clôturé (faux positif / non atteignable) |

## 3. Classement — Trivy réel (`trivy_initial_report.json`)

| # | Priorité | Score | Calcul | CVE | Paquet | Version | CVSS | Exploitabilité | SLA |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **P2** | 6 | 3×2×1 | CVE-2026-24486 | python-multipart | 0.0.6 | 8.6 | NO_KNOWN_EXPLOIT | 30 jours |
| 2 | **P2** | 6 | 3×2×1 | CVE-2026-97687 | urllib3 | 1.26.16 | 8.1 | NO_KNOWN_EXPLOIT | 30 jours |
| 3 | **P2** | 6 | 3×2×1 | CVE-2024-24762 | python-multipart | 0.0.6 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 4 | **P2** | 6 | 3×2×1 | CVE-2024-53981 | python-multipart | 0.0.6 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 5 | **P2** | 6 | 3×2×1 | CVE-2026-42561 | python-multipart | 0.0.6 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 6 | **P2** | 6 | 3×2×1 | CVE-2026-53539 | python-multipart | 0.0.6 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 7 | **P2** | 6 | 3×2×1 | CVE-2025-66418 | urllib3 | 1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 8 | **P2** | 6 | 3×2×1 | CVE-2025-66471 | urllib3 | 1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 9 | **P2** | 6 | 3×2×1 | CVE-2026-21441 | urllib3 | 1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 10 | **P2** | 6 | 3×2×1 | CVE-2026-97689 | urllib3 | 1.26.16 | 7.5 | NO_KNOWN_EXPLOIT | 30 jours |
| 11 | **P2** | 6 | 3×2×1 | CVE-2023-43804 | urllib3 | 1.26.16 | 5.9 | NO_KNOWN_EXPLOIT | 30 jours |
| 12 | **P2** | 6 | 3×2×1 | CVE-2026-44431 | urllib3 | 1.26.16 | 5.3 | NO_KNOWN_EXPLOIT | 30 jours |
| 13 | **P3** | 3 | 3×1×1 | CVE-2024-56201 | jinja2 | 3.1.2 | 8.8 | NO_KNOWN_EXPLOIT | 90 jours |
| 14 | **P3** | 3 | 3×1×1 | CVE-2025-27516 | jinja2 | 3.1.2 | 8.8 | NO_KNOWN_EXPLOIT | 90 jours |
| 15 | **P3** | 3 | 3×1×1 | CVE-2024-56326 | jinja2 | 3.1.2 | 7.8 | NO_KNOWN_EXPLOIT | 90 jours |
| 16 | **P3** | 3 | 3×1×1 | CVE-2025-71176 | pytest | 8.0.0 | 6.8 | NO_KNOWN_EXPLOIT | 90 jours |
| 17 | **P3** | 3 | 3×1×1 | CVE-2024-35195 | requests | 2.31.0 | 5.6 | NO_KNOWN_EXPLOIT | 90 jours |
| 18 | **P3** | 3 | 3×1×1 | CVE-2024-22195 | jinja2 | 3.1.2 | 5.4 | NO_KNOWN_EXPLOIT | 90 jours |
| 19 | **P3** | 3 | 3×1×1 | CVE-2024-34064 | jinja2 | 3.1.2 | 5.4 | NO_KNOWN_EXPLOIT | 90 jours |
| 20 | **P3** | 3 | 3×1×1 | CVE-2026-40347 | python-multipart | 0.0.6 | 5.3 | NO_KNOWN_EXPLOIT | 90 jours |
| 21 | **P3** | 3 | 3×1×1 | CVE-2024-47081 | requests | 2.31.0 | 5.3 | NO_KNOWN_EXPLOIT | 90 jours |
| 22 | **P3** | 3 | 3×1×1 | CVE-2025-50181 | urllib3 | 1.26.16 | 5.3 | NO_KNOWN_EXPLOIT | 90 jours |
| 23 | **P3** | 3 | 3×1×1 | CVE-2026-25645 | requests | 2.31.0 | 4.4 | NO_KNOWN_EXPLOIT | 90 jours |
| 24 | **P3** | 3 | 3×1×1 | CVE-2024-37891 | urllib3 | 1.26.16 | 4.4 | NO_KNOWN_EXPLOIT | 90 jours |
| 25 | **P3** | 3 | 3×1×1 | CVE-2023-45803 | urllib3 | 1.26.16 | 4.2 | NO_KNOWN_EXPLOIT | 90 jours |
| 26 | **P3** | 3 | 3×1×1 | CVE-2026-53537 | python-multipart | 0.0.6 | 3.7 | NO_KNOWN_EXPLOIT | 90 jours |
| 27 | **P3** | 3 | 3×1×1 | CVE-2026-53538 | python-multipart | 0.0.6 | 3.7 | NO_KNOWN_EXPLOIT | 90 jours |
| 28 | **P3** | 3 | 3×1×1 | CVE-2026-53540 | python-multipart | 0.0.6 | 3.7 | NO_KNOWN_EXPLOIT | 90 jours |
