# Investigation: Account & Share Enumeration

## Overview

Simulates anonymous (null-session) SMB discovery against the Windows 11 lab target (`192.168.20.20`) from Kali (`192.168.30.30`) using [enum_users_shares.py](enum_users_shares.py). Each SAMR RID lookup and share access check opens a fresh anonymous SMB connection so Windows Security logs emit distinct telemetry events for Wazuh detection engineering.

## MITRE ATT&CK Mapping

- **T1087.001** — Account Discovery: Local Account
- **T1135** — Network Share Discovery

## Usage

Requires Python 3 and `impacket` on the Kali attacker VM after the [core lab](../../../core-lab/README.md) is running:

```bash
python3 enum_users_shares.py --target 192.168.20.20 --rid-start 500 --rid-end 1100
```

Results are written to `enum_log.csv` (configurable via `--log-file`).

> **Lab use only:** Only run against systems you own and control.
