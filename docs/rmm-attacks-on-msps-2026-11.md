# RMM attacks on MSPs: N-able N-central and ConnectWise ScreenConnect (November 2026)

In the same week of November 2026, attackers went after the two remote management (RMM) platforms that managed service providers use to run their customers' IT. RMM servers hold SYSTEM-level reach into every managed endpoint, so one compromised console can mean dozens of compromised customers.

This page explains the 12 rules added to this repository on 28 November 2026, about two weeks after the first reports. Every rule went through the same pipeline as the others: validation, unit tests with look-alike benign events, ATT&CK tag check and conversion to Splunk, Sentinel and Elastic.

## 1. N-able N-central: 4EverAble2Shell (exploited from 12 November)

| | |
|---|---|
| **What** | Unauthenticated remote code execution as root on on-premises N-central servers with the **Legacy API enabled** and reachable from the internet |
| **How** | One SOAP POST to `/dms/services/ServerUI` with a crafted fault (`exceptionName` = `jline.internal.TerminalLineSettings`) makes the bundled Apache Axis 1.x load an attacker-chosen class (CVE-2026-90436). Commands run through `sh -c` as the `nable` account, then a helper-script flaw gives root. |
| **Seen in the wild** | XMRig miners on 21 servers, 19 of them already on Hotfix 2. Miner options `--rig-id nc_` and `--donate-level 1`, hidden folder `/tmp/.xvd`, persistence through `xvd.service` and a cron entry tagged `# xvkeep`. Exploit client: `python-requests/2.31.0`. |
| **Fix** | Disable the Legacy API, or remove internet exposure. Hotfix 2 does not fix this chain. |

**Rules**

| Rule | Log source | What it catches | Level |
|---|---|---|---|
| `web/ncentral_legacy_api_scripted_soap_post` | Web server | POST to the Legacy API endpoint from a Python client | high |
| `web/ncentral_axis_soap_exploit_body` | WAF / reverse proxy | The 4EverAble2Shell SOAP fault, or an external DTD (Able2Shell XXE, CVE-2026-125883) | critical |
| `linux/ncentral_java_spawns_shell_as_nable` | Linux process creation | The web application starting `sh -c` as `nable` | high |
| `linux/linux_xmrig_miner_command_line` | Linux process creation | Miner command-line options (generic, plus the campaign markers) | high |
| `linux/ncentral_campaign_persistence_files` | Linux file events | `xvd.service`, `/etc/cron.d/xvd`, hidden `.xvd` folders | critical |

## 2. ConnectWise ScreenConnect: SCKit through RMM+ extensions (from 11 November)

| | |
|---|---|
| **What** | Attackers abused five third-party ScreenConnect extensions (Labtech Plus, RMM Plus, RMM+ and two Password Link variants) that expose a remote-command API. ConnectWise found no vulnerability in ScreenConnect itself and disabled the extensions in about 400 partner environments. |
| **How** | Pushed commands fetched `/Bin/ScreenConnect.ClientSetup.msi` into `C:\Windows\Temp\sc.msi` and installed a second, rogue client reporting to the attacker's relay, then stopped the legitimate one. |
| **SCKit** | Runs as SYSTEM, adds Defender path exclusions, persists through a `TrapWatch` scheduled task and a `RelayTrapLiteAlert` Run key under `C:\ProgramData\RelayTrap\`, and uses a copied `sqlite3.exe` to steal `.ASPXAUTH` cookies from technicians' browsers so it can reuse their console sessions. |
| **Fix** | Remove unused extensions, rotate API passphrases, run the technician client 26.6.5 or later, and hunt for ScreenConnect services whose relay host is not yours. |

**Rules**

| Rule | Log source | What it catches | Level |
|---|---|---|---|
| `windows/screenconnect_rogue_client_install` | Process creation | Client installer fetched into Windows Temp, or `sc.msi` installed | high |
| `windows/screenconnect_client_spawns_downloader` | Process creation | ScreenConnect client service starting curl, bitsadmin, certutil or a PowerShell download | medium |
| `windows/sckit_relaytrap_registry` | Registry | `RelayTrapLiteAlert` Run key, Defender exclusions for RelayTrap, ScreenConnect folders or Windows Temp | high |
| `windows/sckit_trapwatch_task_created` | Security 4698 | The `TrapWatch` task, or any new task that runs RelayTrap | critical |
| `windows/browser_cookie_store_read_by_sqlite3` | Process creation | sqlite3 opening browser Cookies or Login Data (generic cookie theft) | high |

## 3. Indicator rules (both campaigns)

| Rule | Log source | Content |
|---|---|---|
| `network/firewall/rmm_msp_campaigns_nov2026_ips` | Firewall | 6 addresses: N-central payload and XXE staging, two mining pools, SCKit relay and secondary C2 |
| `network/dns/rmm_msp_campaigns_nov2026_domains` | DNS | 5 SCKit domains: loader delivery, rogue client hosting, dynamic-DNS C2 |

One address listed by a source as attacker infrastructure (`3.74.48.121`) was left out: it sits in a large cloud provider range, and a firewall match on it alone would be weak evidence.

## Known limits, recorded as tests

| Rule | Limit | Type |
|---|---|---|
| `ncentral_java_spawns_shell_as_nable` | A payload that starts `python3` directly, without `sh -c`, is missed | missed attack |
| `linux_xmrig_miner_command_line` | A renamed miner that reads every option from a config file is missed | missed attack |
| `ncentral_legacy_api_scripted_soap_post` | The user agent is trivial to change; the body and process rules do not depend on it | missed attack |
| `screenconnect_rogue_client_install` | A rogue MSI saved under another name and folder is missed | missed attack |
| `screenconnect_client_spawns_downloader` | Technicians legitimately download files in support sessions | false positive (rule is medium) |

## What could not be covered

- **Agent2Shell** (Windows SYSTEM through N-central agents and probes): no reported exploitation, and public details are thin. Encoded PowerShell from the N-able agent is common in normal RMM use, so a rule on it alone would be noisy.
- **The N-central privilege-escalation step**: the helper script is named in one source only, and its normal use is not documented publicly, so a rule could not be tested against real benign behaviour.
- **Sentinel**: 5 of the 12 rules have no ASIM table in the converter (WAF bodies, Sigma firewall and DNS fields, Security 4698). They convert to Splunk and Elastic.

## Sources

- Hive Pro, [N-able N-central exploit chains give attackers root and SYSTEM access](https://www.hivepro.com/threat-advisory/n-able-n-central-exploit-chains-give-attackers-root-and-system-access)
- SOCRadar, [4EverAble2Shell: N-central zero-day exploited](https://socradar.io/blog/4everable2shell-at-a-glance/)
- Tenable, [Able2Shell: frequently asked questions](https://www.tenable.com/blog/able2shell-frequently-asked-questions-for-reported-n-able-n-central-zero-day-vulnerabilities)
- ThreatDefence, [ScreenConnect RMM+ extension attacks on MSPs: response and hunting](https://threatdefence.com/article/connectwise-screenconnect-rmm-plus-extension-msp-attack-hunting)
- Field Effect, [SCKit campaign targets MSP ScreenConnect environments](https://fieldeffect.com/blog/sckit-campaign-targets-msp-screenconnect-environments)
- The Hacker News, [ConnectWise warns ScreenConnect attacks continue as SCKit targets unpatched systems](https://thehackernews.com/2026/11/connectwise-warns-screenconnect-attacks.html) (17 Nov 2026)
