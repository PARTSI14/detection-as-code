# Detection-as-Code: Sigma Rule Pipeline

[![Detection CI](https://github.com/PARTSI14/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/PARTSI14/detection-as-code/actions/workflows/ci.yml)

One repository for all the Sigma rules from my detection engineering projects, run through a CI pipeline on every commit. Rules are treated like code: they are validated, converted to several SIEM languages, tested against sample logs, and mapped to MITRE ATT&CK automatically.

## Pipeline

| Stage | What it does | Status |
|---|---|---|
| 1. Validate | `sigma check` with every validator turned on. Any error or issue fails the build | ✅ done |
| 2. Convert | Every rule converted to Splunk SPL, Microsoft Sentinel KQL and Elastic (Lucene/ES\|QL) | ⏳ next |
| 3. Unit test | Each rule has sample logs that **must** trigger it and logs that **must not** | ⏳ planned |
| 4. ATT&CK coverage | Navigator layer and coverage table generated from the rule tags | ⏳ planned |

## Rules

40 rules (37 files, 3 with correlation rules) collected from these projects:

| Project | Rules | Platforms |
|---|---|---|
| [armory-castle-vcenter-detections](https://github.com/PARTSI14/armory-castle-vcenter-detections) | 13 | Linux, vCenter, ESXi, proxy, Zeek |
| [hospital-ransomware-nis2-playbook](https://github.com/PARTSI14/hospital-ransomware-nis2-playbook) | 9 | Windows |
| [sandworm-ukraine-grid-ics-attacks](https://github.com/PARTSI14/sandworm-ukraine-grid-ics-attacks) | 9 | Windows, Linux, Zeek (IEC-104) |
| [php2shell-detection-engineering](https://github.com/PARTSI14/php2shell-detection-engineering) | 6 | Web server, WAF, PHP, Linux |

Each rule keeps a link to its source project in `references`.

## Layout

```
rules/
  linux/          10 rules  (process_creation)
  windows/        15 rules  (process_creation, file_event)
  vmware/          3 rules  (vCenter SSO, VAMI, ESXi shell)
  web/             5 rules  (webserver, WAF, Apache, PHP)
  network/zeek/    3 rules
  network/proxy/   1 rule
config/
  validation.yml  validator settings and documented exclusions
.github/workflows/
  ci.yml          the pipeline
```

## Run it locally

```bash
pip install -r requirements.txt
sigma check --validation-config config/validation.yml --fail-on-issues rules/
```

## Validation policy

All validators run, and the build fails on any issue, not just on errors. An exception must be added to [`config/validation.yml`](config/validation.yml) for one rule ID at a time, with a comment that explains why.

Current exceptions:

- An escaped `\?` in the PHP2Shell upload rule, which is meant to match a literal `<?php`.
- The four ICS rules use **ATT&CK for ICS** tags (e.g. `attack.t0881`, `attack.inhibit-response-function`). pySigma's tag validator only knows Enterprise ATT&CK, so these tags were checked by hand against the ICS ATT&CK v20.1 data. Stage 4 will replace this with an automatic ICS tag check.

## Roadmap

- [x] Collect rules and validate them in CI
- [ ] Convert to SPL, KQL and Elastic, and publish the output as build artifacts
- [ ] Unit tests with true-positive and true-negative sample logs per rule
- [ ] ATT&CK Navigator layer generated in CI
- [ ] Port the KQL detections from [connectwise-m365-kql-detections](https://github.com/PARTSI14/connectwise-m365-kql-detections) to Sigma

## License

© 2026 Stelios Partsinevelos. Released under the MIT License (see [LICENSE](LICENSE)). Rules are provided as-is for defensive use. Test before production.
