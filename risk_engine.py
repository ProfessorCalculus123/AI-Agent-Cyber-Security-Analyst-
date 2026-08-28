import json
import sys
import os
from datetime import datetime

# ============================================================
# MITRE ATT&CK MAPPING
#
# Only mapped where there's a real, verified ATT&CK technique for the
# exact behavior the finding describes -- checked against MITRE
# ATT&CK's actual T1021 (Remote Services) sub-technique list, not
# pulled from memory. Guessing a technique ID here would be exactly
# the kind of unverified claim the rest of this pipeline (see
# agent.py's system prompt: "never invent... do not create MITRE
# ATT&CK mappings") is built to prevent -- that constraint should
# apply to this file too, not just to the AI layer.
#
# NET-001 (Telnet): T1021's own description explicitly names Telnet
# as an example of a remote service covered by the PARENT technique,
# but Telnet has no dedicated sub-technique of its own. The 8 real
# sub-techniques are: .001 RDP, .002 SMB/Windows Admin Shares,
# .003 DCOM, .004 SSH, .005 VNC, .006 WinRM, .007 Cloud Services,
# .008 Direct Cloud VM Connections. So NET-001 maps to the PARENT
# T1021 only. (The previous version of this map incorrectly used
# T1021.004 -- that's SSH's sub-technique, not Telnet's. Fixed here.)
#
# NET-002 (FTP) and NET-004 (NetBIOS): no confidently-sourced T1021
# sub-technique covers either directly. Left unmapped rather than
# reusing a neighboring technique's ID inaccurately.
#
# NET-006 (DNS interception/misconfiguration) and NET-007..010
# (missing HTTP headers) are hardening/hygiene observations, not
# adversary techniques -- intentionally unmapped.
# ============================================================

MITRE_MAP = {
    "NET-001": {"technique_id": "T1021", "technique_name": "Remote Services (Telnet)", "tactic": "Lateral Movement"},
    "NET-003": {"technique_id": "T1021.002", "technique_name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    "NET-005": {"technique_id": "T1021.001", "technique_name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement"},
}


def load_json(file):
    with open(file, "r") as f:
        return json.load(f)


# ============================================================
# ASSET CLASSIFICATION
#
# Extended with hostname/vendor patterns for the exact misclassifi-
# cations that showed up repeatedly in earlier reports (iPhones,
# iPad, MacBook, Nest Mini all got tagged "Network Gateway" purely
# because they answered TCP/53 over TCP without a real resolver
# behind them). Closing that gap here means the AI layer doesn't
# have to catch and re-explain it in every single report.
# ============================================================

def classify_asset(host):
    hostname_full = str(host.get("hostname", "")).lower()
    vendor = str(host.get("vendor", "")).lower()

    # Strip the local-domain suffix (e.g. ".modem", ".lan", ".home") before
    # matching keywords. Some routers append a generic domain suffix to
    # EVERY device's hostname regardless of type -- matching the full
    # string caused "mac.modem", "living-room.modem", and
    # "ta-mesh-wlan-4438.modem" to all match "modem" and get incorrectly
    # classified as Network Gateway, even though only the actual router
    # is one. Match against the label before the first dot instead.
    hostname = hostname_full.split(".")[0]

    if any(x in hostname for x in ["iphone", "ipad"]):
        return {"asset_type": "Mobile Endpoint (iOS)", "criticality": "Low",
                "reason": "Hostname indicates an iOS mobile device."}

    if "macbook" in hostname or "imac" in hostname:
        return {"asset_type": "Workstation (macOS)", "criticality": "Medium",
                "reason": "Hostname indicates a macOS laptop/desktop."}

    if "nest" in hostname:
        return {"asset_type": "IoT Device", "criticality": "Low",
                "reason": "Hostname indicates a smart-home/IoT device."}

    if any(x in hostname for x in ["mesh", "wifi", "wlan", "-ap", "accesspoint"]):
        return {"asset_type": "Wireless Access Point", "criticality": "Medium",
                "reason": "Hostname indicates wireless mesh/AP infrastructure."}

    if any(x in hostname for x in ["router", "modem", "gateway"]):
        return {"asset_type": "Network Gateway", "criticality": "Medium",
                "reason": "Hostname indicates routing/gateway infrastructure."}

    if any(x in hostname for x in ["mesh", "wifi", "wlan", "-ap", "accesspoint"]):
        return {"asset_type": "Wireless Access Point", "criticality": "Medium",
                "reason": "Hostname indicates wireless mesh/AP infrastructure."}

    if "apple" in vendor:
        return {"asset_type": "Apple Device (model unconfirmed)", "criticality": "Low",
                "reason": "Vendor OUI indicates Apple hardware; specific model not determinable from hostname alone."}

    if "microsoft" in vendor:
        return {"asset_type": "Windows Endpoint", "criticality": "Medium",
                "reason": "Vendor OUI indicates Microsoft/Windows hardware."}

    return {"asset_type": "Unknown Network Device", "criticality": "Low",
            "reason": "Asset type could not be confidently identified from hostname or vendor."}


def get_mitre(finding_id):
    return MITRE_MAP.get(finding_id)


def calculate_environmental_risk(risk_score, asset_type):
    """
    Adjusts the SCANNER'S OWN risk_score for environment context.
    This does NOT overwrite the finding's authoritative severity or
    risk_score -- it's an ADDITIONAL field, so downstream consumers
    (agent.py) still treat the original scanner values as ground
    truth, per its own system prompt's authority rule.
    """
    if risk_score is None:
        return "Unknown"

    adjusted = risk_score
    if asset_type in ("Network Gateway", "Wireless Access Point"):
        # A finding on core routing infrastructure affects every
        # device behind it -- elevate rather than reduce.
        adjusted += 0.5

    if adjusted >= 8:
        return "High"
    if adjusted >= 5:
        return "Moderate"
    return "Low"


def process_scan(data):
    """
    Reads the GROUPED findings scan_filter.py already produced --
    data["findings"] -- directly.

    THE FIX: the previous version of this function looked for
    findings nested under data["assets"][i]["findings"], expecting
    the raw per-host scanner shape. But scan_filter.py's own output
    never populates that -- its assets are a clean inventory with
    findings deliberately stripped out (see scan_filter.py's
    create_output), and findings live in the separate flat list
    instead. That mismatch meant host.get("findings", []) was always
    an empty list here, so every finding silently vanished before any
    enrichment ran -- this function's entire classification/scoring
    logic was dead code that never executed on real pipeline runs.
    """
    output = {
        "generated": datetime.now().isoformat(),
        "risk_engine_version": "2.0",
        "assets": [],
        "findings": [],
    }

    # --- Classify assets ---
    classified_by_ip = {}
    for host in data.get("assets", data.get("hosts", [])):
        asset_class = classify_asset(host)
        host_record = {**host, **asset_class}
        output["assets"].append(host_record)
        classified_by_ip[host.get("ip")] = asset_class

    # --- Enrich findings: pass through authoritative fields, ADD (never overwrite) ---
    for finding in data.get("findings", []):
        mitre = finding.get("mitre_technique") or get_mitre(finding.get("id"))

        enriched_devices = []
        for dev in finding.get("affected_devices", []):
            dev_enriched = dict(dev)
            dev_enriched["asset_type"] = classified_by_ip.get(dev.get("ip"), {}).get("asset_type", "Unknown")
            enriched_devices.append(dev_enriched)

        worst_asset_type = enriched_devices[0]["asset_type"] if enriched_devices else "Unknown"

        output["findings"].append({
            "id": finding.get("id"),
            "title": finding.get("title"),
            "category": finding.get("category"),
            "severity": finding.get("severity"),               # authoritative -- from the scanner, via scan_filter.py
            "risk_score": finding.get("risk_score"),             # authoritative
            "risk_score_range": finding.get("risk_score_range"),  # only present if it varies by device
            "environmental_risk": calculate_environmental_risk(finding.get("risk_score"), worst_asset_type),
            "confidence": finding.get("confidence"),              # authoritative
            "mitre": mitre,
            "cve_ids": finding.get("cve_ids", []),
            "recommended_fix": finding.get("recommended_fix"),
            "device_count": finding.get("device_count", len(enriched_devices)),
            "affected_devices": enriched_devices,
        })

    return output


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 risk_engine.py <filtered_scan.json>")
        sys.exit(1)

    input_file = sys.argv[1]
    if not os.path.exists(input_file):
        print("File not found")
        sys.exit(1)

    data = load_json(input_file)
    result = process_scan(data)

    output_file = input_file.replace(".json", "_risk_enriched.json")
    with open(output_file, "w") as f:
        json.dump(result, f, indent=4)

    print("[+] Risk analysis complete:")
    print(output_file)


if __name__ == "__main__":
    main()