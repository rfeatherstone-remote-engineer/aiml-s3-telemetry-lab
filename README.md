[![AIML S3 Telemetry CI](https://github.com/rfeatherstone-remote-engineer/aiml-s3-telemetry-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/rfeatherstone-remote-engineer/aiml-s3-telemetry-lab/actions/workflows/ci.yml)

# NIST AI RMF / ISO 42001 S3 Telemetry & Policy Enforcement Lab

Zero-dependency Python 3.12 (`stdlib`-only) compliance evaluator and chaos telemetry simulator validating **NIST AI RMF 1.0**, **ISO/IEC 42001**, and **EU AI Act** S3 guardrails.

## Compliance Control Matrix

| Guardrail Rule | Regulatory Citation | Enforced Telemetry Check |
| :--- | :--- | :--- |
| **DenyInsecureTransport** | NIST AI RMF GOVERN-1.5 | Blocks any request where `secure_transport != True` |
| **DenyUnapprovedMLGovernanceABAC** | EU AI Act Art. 10 / 15 | Blocks access unless `ml_governance_approved == "true"` |
| **DenyNonVPCEndpoint** | ISO 42001 A.6.2.6 | Restricts S3 API calls to `vpce-0123456789abcdef0` |
| **ForbidManualStateMutation** | NIST AI RMF MANAGE-2.4 | Blocks manual ClickOps retention/policy mutations |

## Pipeline Architecture

```text
+--------------------+     +-----------------------+     +--------------------+

| Model Telemetry    | --> | Policy Gate Engine    | --> | Compliance Output  |
| - TLS / VPC Check  |     | - MLGovernance ABAC   |     | - ALLOW -> S3 WORM |
| - ClickOps Chaos   |     | - Anti-ClickOps Guard |     | - DENY  -> Audit   |
+--------------------+     +-----------------------+     +--------------------+
```

## Sample CLI Output
```json
{
  "total": 1,
  "allowed": 1,
  "blocked": 0,
  "results": [{ "id": "mdl-01", "allowed": true, "violations": [] }]
}
```

## Quickstart & Chaos Fault Injection
```bash
# Run full unit & compliance gate test suite
python3 -m unittest discover -s tests -v

# Execute sample AI/ML telemetry audit
python3 src/telemetry_lab.py
```

## CI Supply-Chain Provenance
Every push to `main` runs automated `unittest` validation and publishes immutable `SHA256SUMS` and `sbom.spdx.json` (`SPDX-2.3`) provenance artifacts via GitHub Actions.

## License
Released under the MIT License (`Copyright (c) 2026 rfeatherstone-remote-engineer`).
