# IAM Pathfinder

[![CI](https://github.com/your-username/iam-pathfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/your-username/iam-pathfinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**IAM Pathfinder** is a lightweight, offline-first **Cloud IAM Permission Graph & Least-Privilege Auditor** for AWS and GCP environments. It parses exported IAM configuration snapshots, constructs a directed identity-to-permission graph, identifies over-privileged roles and risky permission combinations, and generates actionable least-privilege remediation reports.

> **Ethical Use & Authorization Disclaimer**
> This tool is designed strictly for **authorized security audits, defensive architecture reviews, and educational lab environments**. It operates solely on static/exported IAM configuration files (read-only analysis) and does not perform live exploitation or unauthorized access. Always obtain explicit written permission before auditing any cloud environment.

## Key Features

- **Multi-Cloud Snapshot Parsing:** Supports AWS IAM (`Users`, `Roles`, `Policies`, `AssumeRolePolicyDocument`) and GCP IAM (`bindings`, `members`, `roles`, `permissions`) JSON exports.
- **Directed Permission & Trust Graph:** Maps `Principal -> Role/Trust -> Policy -> Risky Permission` paths using pure-Python graph traversal (no heavy external graph database required).
- **Declarative YAML Risk Rules:** Easily extend detection logic for wildcard permissions (`*:*`), `iam:PassRole` chains, policy version manipulation, and overly broad trust policies via `rules/iam_risk_rules.yaml`.
- **Actionable Remediations:** Every finding includes a concrete least-privilege fix and high-level security category.
- **Multiple Output Formats:** Rich terminal tables and trees, JSON, Markdown, Mermaid/Graphviz `.dot` graphs, and standalone HTML reports.

## Architecture

```
IAM Snapshot (JSON) ─▶ Parsers (AWS / GCP) ─▶ Directed Permission Graph ─▶ YAML Rule Engine ─▶ Reports (CLI / JSON / HTML / Mermaid)
```

## Quick Start

### 1. Installation

```bash
git clone https://github.com/your-username/iam-pathfinder.git
cd iam-pathfinder
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

### 2. Run a Scan on Sample Snapshots

```bash
# Audit sample AWS IAM snapshot in terminal
iam-pathfinder scan examples/aws_iam_snapshot.json

# Audit sample GCP IAM snapshot and export HTML + JSON reports
iam-pathfinder scan examples/gcp_iam_snapshot.json --provider gcp --html report.html --json report.json

# Export permission graph in Mermaid format
iam-pathfinder graph examples/aws_iam_snapshot.json --format mermaid --out graph.mmd
```

### 3. Run with Docker

```bash
docker build -t iam-pathfinder .
docker run --rm -v "$(pwd)/examples:/data" iam-pathfinder scan /data/aws_iam_snapshot.json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Contributing

Pull requests for additional cloud providers (Azure RBAC), new YAML rules in `rules/iam_risk_rules.yaml`, and test cases are welcome.

## License

Distributed under the MIT License. See [LICENSE](LICENSE) for more information.
