# SOAR Playbook Simulator

[![CI](https://github.com/GarciaVillenaLuis/multicloud-soar-remediation-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/multicloud-soar-remediation-engine/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Rehearse containment before the incident: dry-run SOAR playbooks with MITRE D3FEND mapping.

A simulator for incident-response containment playbooks (isolate compute,
revoke IAM, block storage, forensic snapshot). Feed it a sample alert JSON and
it produces the ordered action plan a SOAR would execute, mapped to MITRE
D3FEND — for tabletop exercises, playbook design and approval-workflow
discussions, where the point is to agree the plan before anyone automates it.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/multicloud-soar-remediation-engine.git
cd multicloud-soar-remediation-engine
python3 multicloud_soar_engine.py --list-playbooks
python3 multicloud_soar_engine.py --playbook PLAYBOOK-ISO-COMPUTE --format json
```

## How it works

- `multicloud_soar_engine.py` — alert parsing, playbook definitions and
  simulated action logs. `playbooks/` and `samples/` hold the definitions and
  example alerts; tests cover parsing and simulation output.

## Limitations — read before relying on it

- **Simulation only.** Nothing is executed against AWS, Azure or GCP; there
  are no cloud SDKs, credentials or API calls. `--live` is rejected with an
  error by design.
- Action plans are starting points for human-approved runbooks, not a
  substitute for tested automation with rollback and guardrails.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
