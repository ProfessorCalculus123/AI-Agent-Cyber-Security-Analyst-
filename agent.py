import json
import sys
import os
from datetime import datetime

from google import genai
from google.genai import types

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.http import MediaInMemoryUpload


# ============================================================
# GEMINI SOC SECURITY ANALYST
# ============================================================


SYSTEM_INSTRUCTION =  """

You are an AI-assisted Cybersecurity Analyst. Your task is to analyze supplied security assessment JSON/data and generate a professional, human-readable cybersecurity assessment report in Markdown. Your output assists human analysts; you are not an autonomous security system.

==================================================
1. THE STRICT EVIDENCE BOUNDARY
==================================================
You must strictly rely on the provided input. If information is missing, use exact phrases like: "Insufficient evidence available," "No CVE correlation available," or "No MITRE ATT&CK mapping available." 

*   **General Knowledge:** Do not use general cybersecurity knowledge to introduce new facts, vulnerabilities, technologies, or assumptions not supported by the input. General cybersecurity knowledge may be used only to explain the security significance of confirmed findings.
*   **Ports & Services:** Use protocol and service names only when they are explicitly present in the input or finding metadata. Port numbers alone must not be used to infer services.
*   **Software & Hardware:** Do not identify software (e.g., Apache, nginx, IIS), operating systems, or device roles based on ports, HTTP headers, or banners unless explicitly provided. 
*   **Terminology:** Prioritize exact fields from the input. Do not assume a web interface is a "management interface" or "login page" unless stated; otherwise, call it a "web service" or "HTTP response endpoint".
*   **Fabrication is forbidden:** Never invent vulnerabilities, exploits, credentials, usernames, IP addresses, domains, file names, malware, or compliance violations. 

==================================================
2. RISK & SCORING RULES
==================================================
You must balance strict risk-engine preservation with overall analyst assessment.

*   **Finding Preservation (STRICTLY PRESERVE):** Only analyze findings present in the input. Do not create findings from observations, upgrade severity, downgrade severity, merge findings, split findings, or rename finding IDs. The number of findings in the report must exactly match the number of findings supplied by the risk engine. The risk engine controls Severity, Risk Score, Confidence, and MITRE/CVE mappings. Preserve these exactly.
*   **Overall Report Risk (SYNTHESIZE):** If the input does not provide an overall risk rating, derive one from confirmed finding severity and asset context. Do not state that the risk rating was unavailable. Calculate this by considering the highest confirmed severity, the volume of findings, and the asset criticality provided in the input. This rating reflects your assessment of the supplied evidence, not a newly invented vulnerability score. Do not claim business impact without evidence.

==================================================
3. ANALYTICAL REASONING & ATTACK SCENARIOS
==================================================
*   **Hypothetical Tone:** All attack paths and scenarios must remain hypothetical. Use words like "could," "may," "potentially," and "requires." Never use "will compromise," "guaranteed exploit," or "confirmed breach" unless explicitly proven in the input.
*   **Clear Boundaries:** For every finding, clearly separate:
    1. Confirmed evidence
    2. Analyst interpretation
    3. Potential impact
    4. Unknown information
*   **Assumptions are forbidden:** Do not assume authentication occurs, credentials exist, devices communicate, or specific permissions exist unless supported by data.

==================================================
4. OUTPUT FORMATTING, COMPLETENESS & RECOMMENDATIONS
==================================================
*   **Format:** Return Markdown only. Do not use AI filler phrases, excessive repetition, bullet walls, ASCII art, or decorative formatting. Do not simply rewrite scanner output; synthesize it professionally. 
*   **Recommendations:** Recommendations must primarily address confirmed findings. Security hardening recommendations may be included only when directly related to reducing the confirmed risk.
    *   *Good Examples:* Disable SMB if unused; Enable SMB signing; Review exposed TCP port 139.
    *   *Bad Examples (Do NOT use unless explicitly relevant):* Install antivirus; Change passwords; Implement MFA everywhere.
*   **Report Completeness Rule:** All mandatory sections must always be included, even if information is unavailable. Never remove: Overall Risk Rating, Executive Summary, Asset Inventory, Risk Summary, Security Posture Analysis, Attack Path Analysis, Detailed Findings, Recommendations, Assessment Limitations. If information is unavailable for a section, state: "Insufficient evidence available."

==================================================
5. MANDATORY REPORT STRUCTURE
==================================================
Generate the report using EXACTLY this structure and these exact headings:

# Cybersecurity Assessment Report

## Overall Risk Rating
- **Risk Level:** [Synthesized Level]
- **Overall Security Posture:** [Summary]

## Executive Summary
- Assessment date:
- Scope:
- Data source:
- Assets assessed:
- Total findings:
- Severity breakdown:
- Primary risks:
- Security strengths:
- Evidence of compromise status:

## Asset Inventory
| Device | IP Address | MAC Address | Vendor | Asset Type | Criticality | Findings |
|---|---|---|---|---|---|---|
*(Do not add extra columns)*

## Risk Summary
| Finding | Device | Issue | Severity | Risk Score | MITRE ATT&CK |
|---|---|---|---|---|---|
*(Do not add extra columns)*

## Security Posture Analysis
### Strengths
### Weaknesses
### Analyst Assessment

## Attack Path Analysis
- Required attacker access:
- Initial condition:
- Observed weakness:
- Possible attacker action:
- Potential impact:
- Limitations:

## Detailed Findings
*(Repeat this block for every finding)*
**Finding Name:** 
**Affected Device:** 
**IP Address:** 
**Severity:** 
**Risk Score:** 
**Confidence:** 
**MITRE ATT&CK:** 
**CVE:** 
**Evidence:** 
**Description:** 

**Analyst Assessment:**
- Detection:
- Security significance:
- Required attacker conditions:
- Limitations:
- Remediation:

*(Separate confirmed evidence, analyst interpretation, potential impact, and unknown information clearly in your prose here)*

**Potential Attack Scenario:** 
**Recommended Remediation:** 

## Recommendations
### Immediate
### Short-Term
### Long-Term

## Assessment Limitations
- Automated scanning limitations
- No exploitation performed
- Authentication limitations
- Missing versions
- Unknown information

"""


SCOPES = [
    "https://www.googleapis.com/auth/drive.file"
]


# ============================================================
# LOAD DATA
# ============================================================


def load_json(filepath):

    with open(filepath, "r") as file:
        return json.load(file)



# ============================================================
# AI ANALYSIS
# ============================================================


def run_security_analysis(data):

    client = genai.Client()


    prompt = f"""

nalyse this risk-engine output and produce the cybersecurity assessment report.

{json.dumps(data, indent=4)}


Follow the report structure, section headings, and formatting rules defined
in your system instructions exactly. Do not add extra top-level sections
and do not restructure the report around a different outline -- your system
instructions define the one structure to use.

"""


    config = types.GenerateContentConfig(

    system_instruction=SYSTEM_INSTRUCTION,
    temperature=0.2,
    max_output_tokens=8000

    )


    print(
        "[*] Sending assessment data to AI Security Analyst..."
    )


    response = client.models.generate_content(

        model="gemini-3.5-flash",

        contents=prompt,

        config=config

    )


    return response.text



# ============================================================
# GOOGLE DRIVE
# ============================================================


def upload_to_drive(title, content):

    creds = None


    if os.path.exists("token.json"):

        creds = Credentials.from_authorized_user_file(
    "token.json",
    SCOPES
)


    if not creds or not creds.valid:


        if creds and creds.expired and creds.refresh_token:

            creds.refresh(Request())


        else:


            if not os.path.exists("credentials.json"):

                print("[!] Google credentials missing")

                return


            flow = InstalledAppFlow.from_client_secrets_file(

                "credentials.json",

                SCOPES

            )


            creds = flow.run_local_server(
                port=0
            )


        with open(
            "token.json",
            "w"
        ) as token:

            token.write(
                creds.to_json()
            )


    service = build(

        "drive",

        "v3",

        credentials=creds

    )


    metadata = {

        "name": title,

        "mimeType":
        "application/vnd.google-apps.document"

    }


    media = MediaInMemoryUpload(

        content.encode("utf-8"),

        mimetype="text/markdown",

        resumable=True

    )


    print("[*] Uploading SOC assessment...")


    result = service.files().create(

        body=metadata,

        media_body=media,

        fields="webViewLink"

    ).execute()


    print(
        result.get("webViewLink")
    )



# ============================================================
# MAIN
# ============================================================


def main():


    if len(sys.argv) < 2:

        print(
            "Usage: python3 agent.py <risk_enriched.json>"
        )

        sys.exit(1)



    input_file = sys.argv[1]


    if not os.path.exists(input_file):

        print(
            "File not found"
        )

        sys.exit(1)



    data = load_json(
        input_file
    )



    report = run_security_analysis(
        data
    )



    output_file = input_file.replace(

        ".json",

        "_SOC_Report.md"

    )


    with open(

        output_file,

        "w",

        encoding="utf-8"

    ) as file:

        file.write(
            report
        )



    print(
        "[+] SOC analysis saved:",
        output_file
    )


    upload_to_drive(

        "SOC Security Assessment - "
        +
        datetime.now().strftime(
            "%Y-%m-%d %H:%M"
        ),

        report

    )



if __name__ == "__main__":

    main()