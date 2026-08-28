import json
import sys
import os
from datetime import datetime

# ============================================================
# NOTE ON DESIGN (read this before changing scoring logic here)
#
# This stage does NOT recompute severity, risk_score, or confidence,
# and it does NOT do its own MITRE mapping. Those are the scanner's
# job (HostScanner.py's Finding dataclass) -- it derives them from
# live evidence, and for some rules the risk_score is DYNAMIC per
# host (e.g. SMB's risk_score depends on that specific host's
# SMBv1/signing state -- it is NOT the same number on every device).
# Recomputing scores here from a separate guess-table would silently
# overwrite an accurate, host-specific value with a generic one, and
# disagree with the scanner's own output -- exactly the inconsistency
# the rest of this pipeline (see agent.py's system prompt: "risk
# engine is authoritative ... do not modify these values") exists to
# prevent.
#
# This stage's real job: group findings by stable finding ID across
# every device that has them, so a report can say "affects N devices"
# instead of repeating the same finding N times. Because severity/
# risk_score can legitimately differ per device, each device's own
# values are preserved individually in affected_devices. The group-
# level severity/risk_score is the WORST CASE across those instances
# (for prioritization) -- not an assumed-uniform value.
# ============================================================

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}


def load_json(filename):
    with open(filename, "r") as f:
        return json.load(f)


def clean_device_entry(asset, finding):
    """
    One device's instance of a finding. Keeps THAT device's own
    severity/risk_score/confidence/evidence/recommendation exactly as
    the scanner computed them for it, since these can legitimately
    vary between devices for the same finding ID.
    """
    return {
        "ip": asset.get("ip", "Unknown"),
        "hostname": asset.get("hostname", "Unknown"),
        "mac": asset.get("mac", "Unknown"),
        "vendor": asset.get("vendor", "Unknown"),
        "severity": finding.get("severity"),
        "risk_score": finding.get("risk_score"),
        "confidence": finding.get("confidence"),
        "evidence": finding.get("evidence", []),
        "recommendation": finding.get("recommendation"),
    }


def filter_findings(scan_data):
    """
    Groups every finding instance, across all assets, by finding ID.
    Reads assets[i]["findings"] -- this is where the scanner actually
    puts them (confirmed against HostScanner.py's save_results()).
    Returns a list of grouped finding dicts.
    """
    grouped = {}

    assets = scan_data.get("assets", scan_data.get("hosts", []))

    for asset in assets:
        for finding in asset.get("findings", []):
            finding_id = finding.get("id", "UNKNOWN")

            if finding_id not in grouped:
                grouped[finding_id] = {
                    "id": finding_id,
                    "title": finding.get("title", "Unknown Finding"),
                    "category": finding.get("category"),
                    # Rule-fixed fields: assumed identical across every
                    # instance of the same finding ID, since they come
                    # from the rule definition itself, not per-host
                    # evidence (unlike severity/risk_score above).
                    "cve_ids": finding.get("cve_ids", []),
                    "mitre_technique": finding.get("mitre_technique"),
                    "affected_devices": [],
                }

            grouped[finding_id]["affected_devices"].append(
                clean_device_entry(asset, finding)
            )

    # Derive group-level severity/risk_score/confidence from the
    # actual worst-case device instance -- never from a lookup table.
    for entry in grouped.values():
        devices = entry["affected_devices"]
        entry["device_count"] = len(devices)

        worst = max(
            devices,
            key=lambda d: (
                SEVERITY_RANK.get(str(d.get("severity", "")).lower(), 0),
                d.get("risk_score") if d.get("risk_score") is not None else -1,
            ),
        )
        entry["severity"] = worst["severity"]
        entry["risk_score"] = worst["risk_score"]
        entry["confidence"] = worst["confidence"]
        entry["recommended_fix"] = worst["recommendation"]

        risk_scores = [d["risk_score"] for d in devices if d.get("risk_score") is not None]
        if risk_scores and max(risk_scores) != min(risk_scores):
            # Only present when it's actually informative -- e.g. SMB
            # scoring 7.0 on one host and 10.0 on another with SMBv1
            # enabled. Omitted entirely when every instance agrees.
            entry["risk_score_range"] = {"min": min(risk_scores), "max": max(risk_scores)}

    return list(grouped.values())


def create_output(scan_file, findings, assets):
    # Strip "findings" off each asset before writing it to the
    # inventory list -- that data now lives exclusively in the flat
    # `findings` list below. Keeping it in both places is exactly the
    # kind of duplicated, driftable state that caused the original bug.
    asset_summaries = [
        {k: v for k, v in asset.items() if k != "findings"}
        for asset in assets
    ]

    return {
        "generated": datetime.now().isoformat(),
        "source": scan_file,
        "report_type": "SOC Security Assessment",
        "asset_count": len(asset_summaries),
        "finding_count": len(findings),
        "assets": asset_summaries,
        "findings": findings,
    }


def save_output(output, filename):
    with open(filename, "w") as f:
        json.dump(output, f, indent=4)
    print(f"[+] Filtered report saved: {filename}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 scan_filter.py <scan.json>")
        sys.exit(1)

    input_file = sys.argv[1]
    if not os.path.exists(input_file):
        print("[-] File not found")
        sys.exit(1)

    scan_data = load_json(input_file)
    assets = scan_data.get("assets", scan_data.get("hosts", []))
    findings = filter_findings(scan_data)
    output = create_output(input_file, findings, assets)

    output_file = input_file.replace(".json", "_filtered.json")
    save_output(output, output_file)


if __name__ == "__main__":
    main()