# Detection-as-Code: Sigma Rule Pipeline

[![Detection CI](https://github.com/PARTSI14/detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/PARTSI14/detection-as-code/actions/workflows/ci.yml)

One repository for all the Sigma rules from my detection engineering projects, run through a CI pipeline on every commit. Rules are treated like code: they are validated, converted to several SIEM languages, tested against sample logs, and mapped to MITRE ATT&CK automatically.

## Pipeline

| Stage | What it does | Status |
|---|---|---|
| 1. Validate | `sigma check` with every validator turned on. Any error or issue fails the build | ✅ done |
| 2. Convert | Every rule converted to Splunk SPL, Microsoft Sentinel KQL (ASIM) and Elastic Lucene (ECS). Report in the job summary, queries as a build artifact | ✅ done |
| 3. Unit test | Each rule has sample logs that **must** trigger it and logs that **must not**. Rules are executed for real with the pySigma SQLite backend | 🔄 13 / 37 rules |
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
  validation.yml             validator settings and documented exclusions
  conversion-expected.yml    which targets each rule must keep converting to
scripts/
  convert.py                 converts every rule and writes the report
  run_tests.py               runs every rule against its sample events
tests/                       one test file per rule, same path as the rule
.github/workflows/
  ci.yml                     the pipeline
```

## Run it locally

```bash
# Stage 1: validate
pip install -r requirements.txt
sigma check --validation-config config/validation.yml --fail-on-issues rules/

# Stage 3: unit tests (same environment as stage 1)
python scripts/run_tests.py

# Stage 2: convert (use a separate virtual environment, see below)
pip install -r requirements-convert.txt
python scripts/convert.py      # queries in build/queries/, report in build/conversion-report.md
```

## Conversion results

| Target | Converted | Notes |
|---|---|---|
| Splunk SPL | 37 / 37 | Includes the 3 correlation rules |
| Elastic Lucene (ECS) | 34 / 37 | The Lucene backend does not support correlation rules |
| Sentinel KQL (ASIM) | 23 / 37 | ASIM has no table for Zeek, vCenter/ESXi, Apache or PHP logs, and the backend does not support correlation rules |

Download the queries from the latest run: **Actions → latest run → Artifacts → `converted-queries`**. The per-rule matrix is in the run's job summary.

**How the build treats conversion failures.** A backend that cannot handle a log source is expected, so it is reported and does not fail the build. The build fails if a rule converts to no target at all, or if a rule stops converting to a target listed in [`config/conversion-expected.yml`](config/conversion-expected.yml). That file is the regression baseline.

**Two toolchains.** Validation uses sigma-cli 4 / pySigma 2 for the newest validators. The Elastic and Kusto backends still require pySigma 1.x, so conversion runs in its own job with [`requirements-convert.txt`](requirements-convert.txt). Both are pinned.

**Known limits of the converted queries**

- Linux, proxy, web and VMware rules have no field-mapping pipeline for Elastic, so their Lucene queries keep the generic Sigma field names (`CommandLine`, `Image`). Map them to ECS (`process.command_line`, `process.executable`) for your index.
- Windows and Zeek rules use the ECS pipelines (`ecs_windows`, `ecs_zeek_beats`).
- To bring the Sentinel coverage up, the custom log sources need their own table mappings (e.g. a custom table for ESXi `shell.log`). This is on the roadmap.

## Unit tests

Every rule gets a test file at the same path under `tests/`. Each case is a small set of log events:

```yaml
match:                    # must trigger the rule
  - name: SSH turned on
    event: {cs-method: PUT, cs-uri-stem: /rest/appliance/access/ssh}
no_match:                 # look-alike benign activity, must NOT trigger
  - name: SSH state only read
    event: {cs-method: GET, cs-uri-stem: /rest/appliance/access/ssh}
known_false_positive:     # triggers today but should not: a documented limit
  - name: host suffix match is too loose
    reason: "endswith 'slack.com' also matches notslack.com"
    event: {cs-host: notslack.com, c-uri: "https://notslack.com/api/conversations.history"}
```

The runner converts each rule to SQL with the [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite), loads the case's events into an in-memory SQLite table and executes the query. So the test exercises the real rule logic, including correlation rules. Fieldless keyword rules (ESXi `shell.log`, vCenter SSO) match against the event's `message` field.

`known_false_positive` cases keep rule limits visible. If someone fixes the rule, that case stops matching and the test fails with a note to move it to `no_match`, so the documentation cannot go stale.

**Found by the tests so far**

| Rule | Limit |
|---|---|
| `proxy_slack_api_from_server` | `endswith: 'slack.com'` also matches look-alike domains (`notslack.com`). Changing it to `'.slack.com'` breaks detection of calls to the bare `slack.com` host, which the tests also caught. The fix needs both conditions. |
| `esxi_shell_ssh_key_or_vmfs_staging` | `'/.a'` matches any dot-folder starting with `a` on a datastore (e.g. `.archive`). |
| `linux_nmap_vmware_management_ports` | Port numbers are plain substrings, so `2012` also matches inside paths or other numbers. |

The runner was checked by breaking rules on purpose (removing a filter, changing a method, tightening a domain): every change made the expected tests fail.

## Validation policy

All validators run, and the build fails on any issue, not just on errors. An exception must be added to [`config/validation.yml`](config/validation.yml) for one rule ID at a time, with a comment that explains why. Current exceptions:

- An escaped `\?` in the PHP2Shell upload rule, which is meant to match a literal `<?php`.
- The four ICS rules use **ATT&CK for ICS** tags (e.g. `attack.t0881`, `attack.inhibit-response-function`). pySigma's tag validator only knows Enterprise ATT&CK, so these tags were checked by hand against the ICS ATT&CK v20.1 data. Stage 4 will replace this with an automatic ICS tag check.

## Roadmap

- [x] Collect rules and validate them in CI
- [x] Convert to SPL, KQL and Elastic, and publish the output as build artifacts
- [ ] Map the custom log sources (Zeek, vCenter, ESXi, web) for Sentinel KQL
- [x] Unit test runner and tests for the 13 vCenter rules
- [ ] Tests for the remaining 24 rules, then make tests mandatory (`--require-all`)
- [ ] ATT&CK Navigator layer generated in CI
- [ ] Port the KQL detections from [connectwise-m365-kql-detections](https://github.com/PARTSI14/connectwise-m365-kql-detections) to Sigma

## License

© 2026 Stelios Partsinevelos. Released under the MIT License (see [LICENSE](LICENSE)). Rules are provided as-is for defensive use. Test before production.
