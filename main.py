import subprocess
import sys
import os


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def run():

    print("=" * 60)
    print("SOC AI Vulnerability Assessment Pipeline")
    print("=" * 60)


    # --------------------------------------------------
    # 1. Run Scanner
    # --------------------------------------------------

    print("[1/4] Running network scanner...")

    subprocess.run(
        [
            sys.executable,
            os.path.join(BASE_DIR, "HostScanner.py")
        ],
        check=True
    )


    scan_folder = os.path.join(
        BASE_DIR,
        "scan_results"
    )


    scans = [
        f for f in os.listdir(scan_folder)
        if f.endswith(".json")
        and "_filtered" not in f
        and "_risk" not in f
    ]


    if not scans:
        print("[-] No scan files found.")
        sys.exit(1)


    latest_scan = max(
        scans,
        key=lambda x: os.path.getctime(
            os.path.join(scan_folder, x)
        )
    )


    scan_file = os.path.join(
        scan_folder,
        latest_scan
    )


    print(
        f"[+] Scan file: {scan_file}"
    )


    # --------------------------------------------------
    # 2. Filter
    # --------------------------------------------------

    print("[2/4] Filtering scan data...")


    subprocess.run(
        [
            sys.executable,
            os.path.join(BASE_DIR, "scan_filter.py"),
            scan_file
        ],
        check=True
    )


    filtered_file = scan_file.replace(
        ".json",
        "_filtered.json"
    )


    # --------------------------------------------------
    # 3. Risk Engine
    # --------------------------------------------------

    print("[3/4] Running risk engine...")


    subprocess.run(
        [
            sys.executable,
            os.path.join(BASE_DIR, "risk_engine.py"),
            filtered_file
        ],
        check=True
    )


    risk_file = filtered_file.replace(
        ".json",
        "_risk_enriched.json"
    )


    if not os.path.exists(risk_file):
        print("[-] Risk engine failed to create output.")
        sys.exit(1)


    # --------------------------------------------------
    # 4. AI Report Generator
    # --------------------------------------------------

    print("[4/4] Generating SOC report...")


    agent_result = subprocess.run(
        [
            sys.executable,
            os.path.join(BASE_DIR, "agent.py"),
            risk_file
        ]
    )


    if agent_result.returncode != 0:

        print("[!] AI report generation failed.")
        print("[!] Scan, filtering, and risk analysis completed successfully.")

    else:

        print("[+] SOC report generated successfully.")


    print("=" * 60)
    print("Assessment Complete")
    print("=" * 60)



if __name__ == "__main__":
    run()