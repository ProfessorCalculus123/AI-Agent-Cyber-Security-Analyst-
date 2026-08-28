# SOC AI Vulnerability Assessment Pipeline

An automated LAN security assessment pipeline that discovers devices on a network, evaluates them against a set of security rules, enriches the findings with asset classification and MITRE ATT&CK context, and generates a professional Markdown SOC report using an LLM — with strict guardrails against hallucinated findings.

## How it works

The pipeline runs as four sequential stages, orchestrated by `main.py`:

```
HostScanner.py  →  scan_filter.py  →  risk_engine.py  →  agent.py
   (scan)            (group)            (enrich)          (report)
```

1. **`HostScanner.py`** — Active network scanner. Discovers live hosts via ARP/mDNS/DHCP, resolves MAC vendors offline, probes common ports, and runs a rules engine (`RULES`) that flags exposed services (Telnet, FTP, SMB, RDP, NetBIOS), missing HTTP security headers, and DNS anomalies. Requires explicit authorization confirmation before scanning and logs every authorized run. Detects and reports changes (new/missing devices, IP changes, service changes) against the previous scan. Outputs a raw scan JSON.

2. **`scan_filter.py`** — Groups every finding instance across all devices by finding ID, so a report can say "affects N devices" instead of repeating the same finding per host. Preserves each device's own severity/risk score individually (since these can legitimately differ per device — e.g. SMB signing state), and derives the group-level severity from the worst-case instance.

3. **`risk_engine.py`** — Classifies each asset by type (mobile, workstation, IoT, gateway, AP, etc.) from hostname/vendor patterns, adjusts risk for environmental context (e.g. elevating findings on gateway/AP infrastructure), and maps findings to verified MITRE ATT&CK techniques. Never overwrites the scanner's authoritative severity/risk score/confidence — only adds context alongside it.

4. **`agent.py`** — Sends the enriched findings to an LLM (Gemini) with a system prompt that enforces a strict evidence boundary: no invented vulnerabilities, no severity changes, no assumptions beyond the supplied data, hypothetical language only for attack scenarios, and a fixed report structure (Executive Summary, Asset Inventory, Risk Summary, Attack Path Analysis, Detailed Findings, Recommendations, Assessment Limitations). The finished report is saved locally and optionally uploaded to Google Drive.

## Requirements

- Python 3.9+
- `scapy`, `manuf` (optional, for MAC vendor lookup)
- `google-genai`
- `google-auth`, `google-auth-oauthlib`, `google-api-python-client` (for Drive upload)
- A Gemini API key available to the environment
- Administrator/root privileges (required for raw packet scanning)

## Setup

```bash
pip install scapy manuf google-genai google-auth google-auth-oauthlib google-api-python-client
```

For Google Drive upload, place your OAuth `credentials.json` (from Google Cloud Console, Desktop app type, Drive API enabled) in the project root. The first run will open a browser consent flow and save a `token.json` for future runs.

**Do not commit `credentials.json` or `token.json` — see Security Notes below.**

## Usage

Run the full pipeline:

```bash
python3 main.py
```

Or run each stage independently:

```bash
python3 HostScanner.py
python3 scan_filter.py scan_results/<scan>.json
python3 risk_engine.py scan_results/<scan>_filtered.json
python3 agent.py scan_results/<scan>_filtered_risk_enriched.json
```

Each stage reads the previous stage's output and writes its own JSON file into `scan_results/`. The final Markdown report is saved as `<scan>_..._SOC_Report.md`.

## Authorization

`HostScanner.py` performs active probing (port scans, banner grabs, OS fingerprinting) and requires typed confirmation before running. **Only scan networks you own or are explicitly authorized to test.** Every authorized run is logged to `scan_log.txt`.

## Security Notes

- `credentials.json` and `token.json` contain live OAuth secrets and must never be committed to version control. Add both to `.gitignore`.
- Raw scan output in `scan_results/` may contain real hostnames, IPs, and MAC addresses from your network — treat as sensitive and exclude from any public repo.
- The AI report stage passes scan data (including attacker-influenceable fields like device hostnames) into an LLM prompt; sanitize untrusted string fields before extending this pipeline.

## Disclaimer

This tool assists human security analysts. It is not an autonomous security system and does not perform exploitation. All AI-generated assessments should be reviewed by a qualified analyst before action is taken.

## Example Finding

**SMB Exposed**
- Severity: High
- Risk Score: 10.0
- Affected Assets: 2
- MITRE ATT&CK: T1021.002
- Evidence: TCP/445 open; SMBv1 enabled; SMB signing not required
- Recommended Action: Disable SMBv1 and require SMB signing
