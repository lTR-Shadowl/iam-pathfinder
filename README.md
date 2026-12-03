<div align="center">

```text
 ___    _    __  __   ____       _   _      __ _           _           
|_ _|  / \  |  \/  | |  _ \ __ _| |_| |__  / _(_)_ __   __| | ___ _ __ 
 | |  / _ \ | |\/| | | |_) / _` | __| '_ \| |_| | '_ \ / _` |/ _ \ '__|
 | | / ___ \| |  | | |  __/ (_| | |_| | | |  _| | | | | (_| |  __/ |   
|___/_/   \_\_|  |_| |_|   \__,_|\__|_| |_|_| |_|_| |_|\__,_|\___|_|   
```

### **Offline-First Cloud IAM Permission Graph & Least-Privilege Auditor**
*Uncover hidden privilege escalation paths across AWS & GCP before attackers do.*

<p align="center">
  <a href="https://github.com/lTR-Shadowl/iam-pathfinder/actions/workflows/ci.yml"><img src="https://github.com/lTR-Shadowl/iam-pathfinder/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+" /></a>
  <a href="https://github.com/lTR-Shadowl/iam-pathfinder/stargazers"><img src="https://img.shields.io/github/stars/lTR-Shadowl/iam-pathfinder?style=social" alt="GitHub stars" /></a>
</p>

[Why IAM Pathfinder](#-why-iam-pathfinder) • [Terminal Demo](#-terminal-preview) • [Graph Engine](#-permission-graph-example) • [Quick Start](#-quick-start) • [Rules](#-detection-rules)

</div>

> [!WARNING]
> **Ethical Use & Authorization Disclaimer**
> **IAM Pathfinder** is built strictly for **authorized security audits, defensive architecture reviews, Purple Team exercises, and isolated lab environments**. It performs read-only analysis on exported IAM configuration snapshots and never executes live exploitation. Always obtain explicit written authorization before auditing any cloud environment.

## 🎯 Why IAM Pathfinder?

Modern cloud breaches rarely happen from a single misconfiguration—they happen through **chained permissions** (`User -> AssumeRole -> Policy -> Risky Action`). **IAM Pathfinder** builds a directed identity-to-permission graph in pure Python (no heavy Neo4j database required) to expose hidden escalation paths and provide immediate least-privilege remediations.

## 🖥 Terminal Preview

```text
$ iam-pathfinder scan examples/aws_iam_snapshot.json

╭──────────────────────── IAM Pathfinder Audit Summary ────────────────────────╮
│ Provider: AWS   Principals: 5   Graph Edges: 18                              │
│ CRITICAL: 1  HIGH: 3  MEDIUM: 1  LOW: 0                                      │
╰──────────────────────────────────────────────────────────────────────────────╯
┏━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Rule        ┃ Severity ┃ Principal         ┃ Finding & Escalation Path       ┃
┡━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ IAM-AWS-001 │ CRITICAL │ legacy-admin      │ Full Administrative Wildcard    │
│             │          │                   │ legacy-admin -> LegacyFullAdmin │
│ IAM-AWS-003 │ HIGH     │ ci-deploy-bot     │ Unrestricted PassRole + Compute │
│             │          │                   │ ci-deploy-bot -> AppDeployRole  │
│ IAM-AWS-005 │ MEDIUM   │ VendorSupportRole │ Broad Trust Policy (AWS: *)     │
└─────────────┴──────────┴───────────────────┴─────────────────────────────────┘
```

## 🕸 Permission Graph Example

IAM Pathfinder automatically exports interactive **Mermaid** and **Graphviz DOT** attack-path graphs from your cloud snapshots:

```mermaid
flowchart LR
    U1["ci-deploy-bot (user)"] -->|ASSUMES_ROLE| R1["AppDeploymentRole (role)"]
    R1 -->|HAS_POLICY| P1["LambdaBuilderPolicy (policy)"]
    P1 -->|GRANTS_PERMISSION| A1["iam:PassRole"]
    P1 -->|GRANTS_PERMISSION| A2["lambda:CreateFunction"]
    EXT["external:AWS:*"] -->|CAN_ASSUME| R2["VendorSupportRole (role)"]
    R2 -->|HAS_POLICY| P2["PolicyMaintainer (policy)"]
    P2 -->|GRANTS_PERMISSION| A3["iam:CreatePolicyVersion"]
```

## ⚡ Key Features

- **Multi-Cloud Snapshot Parsing:** Auto-detects and parses **AWS IAM** (`Users`, `Roles`, `Policies`, `AssumeRolePolicyDocument`) and **GCP IAM** (`bindings`, `members`, `roles`, `permissions`) JSON exports.
- **Zero-Dependency Graph Traversal:** Pure-Python BFS pathfinder traces multi-hop `AssumeRole` and trust chains in milliseconds.
- **Declarative YAML Rule Engine:** Customize or add new risk signatures in `rules/iam_risk_rules.yaml` without touching Python code.
- **Multi-Format Reporting:** Export findings as **Rich Terminal Tables**, **JSON** (for CI/CD pipelines), **Standalone Dark-Mode HTML**, **Mermaid**, or **Graphviz `.dot`**.

## 🚀 Quick Start

```bash
git clone [https://github.com/lTR-Shadowl/iam-pathfinder.git](https://github.com/lTR-Shadowl/iam-pathfinder.git)
cd iam-pathfinder
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### Usage Examples

```bash
# 1. Audit an AWS IAM snapshot in the terminal
iam-pathfinder scan examples/aws_iam_snapshot.json

# 2. Audit a GCP snapshot & generate Dark-Mode HTML + JSON reports
iam-pathfinder scan examples/gcp_iam_snapshot.json --provider gcp --html report.html --json report.json

# 3. Export the identity & trust graph in Mermaid format
iam-pathfinder graph examples/aws_iam_snapshot.json --format mermaid --out graph.mmd

# 4. List all active YAML audit rules
iam-pathfinder rules
```

### 🐳 Run via Docker

```bash
docker build -t iam-pathfinder .
docker run --rm -v "$(pwd)/examples:/data" iam-pathfinder scan /data/aws_iam_snapshot.json
```

## 🛡 Detection Rules

| Rule ID | Provider | Severity | Focus Area |
| :--- | :--- | :--- | :--- |
| `IAM-AWS-001` | AWS | **CRITICAL** | Full Administrative Wildcard (`*:*` on `*`) |
| `IAM-AWS-002` | AWS | **HIGH** | Policy Version Manipulation (`iam:CreatePolicyVersion`) |
| `IAM-AWS-003` | AWS | **HIGH** | Unrestricted `iam:PassRole` + Compute Provisioning |
| `IAM-AWS-004` | AWS | **HIGH** | Direct Policy Attachment (`AttachUserPolicy` / `PutRolePolicy`) |
| `IAM-AWS-005` | AWS | **MEDIUM** | Broad Cross-Account / Wildcard Trust Policies |
| `IAM-GCP-001` | GCP | **CRITICAL** | Primitive `roles/owner` or `roles/editor` Bindings |
| `IAM-GCP-002` | GCP | **HIGH** | Service Account Impersonation (`getAccessToken` / `actAs`) |
| `IAM-GCP-003` | GCP | **HIGH** | Project-Wide IAM Modification (`setIamPolicy`) |

## 🗺 Roadmap

- [ ] **Azure RBAC** snapshot parser & role assignment graph
- [ ] **Terraform Plan (`.tfstate` / `.json`)** pre-deployment IAM auditing
- [ ] **SARIF** output format for native GitHub Code Scanning integration

## 🤝 Contributing

Contributions, new YAML rules, and bug reports are welcome! If this project helped your cloud security workflow, consider giving it a **⭐ Star** on GitHub.

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.
