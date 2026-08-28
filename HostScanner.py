import scapy.all as scapy
import socket
import ssl
import time
import re
import os
import json
import threading
import concurrent.futures
import sys
import subprocess
import random
from dataclasses import dataclass, field, asdict

# ------------------------------------------------------------------
# THREADING & SOCKET LOCKS
# ------------------------------------------------------------------
SCAPY_LOCK = threading.Lock()

# ------------------------------------------------------------------
# MAC VENDOR LOOKUP (offline)
# ------------------------------------------------------------------
try:
    from manuf import manuf
    _MAC_PARSER = manuf.MacParser()
    _VENDOR_LOOKUP_AVAILABLE = True
except ImportError:
    _MAC_PARSER = None
    _VENDOR_LOOKUP_AVAILABLE = False


def get_vendor(mac):
    """Resolve a MAC address's OUI to a manufacturer name. Returns 'Unknown' on any failure."""
    if not _VENDOR_LOOKUP_AVAILABLE:
        return "Unknown (install 'manuf' for vendor lookup)"
    try:
        vendor = _MAC_PARSER.get_manuf_long(mac)
        return vendor if vendor else "Unknown"
    except Exception:
        return "Unknown"


# ------------------------------------------------------------------
# SECURITY RULES ENGINE
# ------------------------------------------------------------------
@dataclass
class Finding:
    id: str                   
    title: str                 
    severity: str              
    category: str              
    confidence: str            
    port: int
    service: str
    description: str
    evidence: list             
    recommendation: str
    risk_score: float          
    risk_factors: dict = field(default_factory=dict)
    mitre_technique: str = None                        
    cve_ids: list = field(default_factory=list)         
    cvss_score: float = None                            


def rule_telnet_open(summary):
    if 23 in summary["open_ports"]:
        return [Finding(
            id="NET-001", title="Telnet exposed", severity="high",
            category="exposed_service", confidence="confirmed",
            port=23, service="Telnet",
            description="Telnet transmits credentials and all session data in cleartext.",
            evidence=["TCP port 23 open"],
            recommendation="Disable Telnet; use SSH for remote administration instead.",
            risk_score=7.5,
            risk_factors={"service_exposed": 4.0, "protocol": 3.5}
        )]
    return []

def rule_ftp_plaintext(summary):
    if 21 in summary["open_ports"]:
        return [Finding(
            id="NET-002", title="FTP exposed", severity="medium",
            category="exposed_service", confidence="confirmed",
            port=21, service="FTP",
            description="FTP transmits credentials and file data in cleartext.",
            evidence=["TCP port 21 open"],
            recommendation="Replace with SFTP or FTPS if file transfer is required.",
            risk_score=5.5,
            risk_factors={"service_exposed": 3.0, "protocol": 2.5}
        )]
    return []

def rule_rdp_exposed(summary):
    if 3389 in summary["open_ports"]:
        return [Finding(
            id="NET-005", title="RDP exposed", severity="high",
            category="exposed_service", confidence="confirmed",
            port=3389, service="RDP",
            description="RDP is one of the most common ransomware entry vectors, especially when reachable beyond the local network.",
            evidence=["TCP port 3389 open"],
            recommendation="Restrict RDP to VPN-only access, enforce Network Level Authentication, disable if unused.",
            risk_score=8.0,
            risk_factors={"service_exposed": 5.0, "protocol": 3.0}
        )]
    return []

def rule_dns_interception(summary):
    dns_status = summary.get("dns_status")
    if dns_status == "intercepted":
        return [Finding(
            id="NET-006", title="Unusual DNS behaviour detected", severity="medium",
            category="misconfiguration", confidence="inconclusive",
            port=53, service="DNS",
            description="DNS service is returning forged answers for non-existent domains.",
            evidence=[f"UDP DNS validation: {summary['dns_detail']}"],
            recommendation="This behaviour is commonly seen with DNS proxies, content filters or captive portals. Verify whether this behaviour is expected.",
            risk_score=3.4,
            risk_factors={"configuration": 3.4}
        )]
    return []

def rule_smb_netbios_exposed(summary):
    findings = []
    if 445 in summary["open_ports"]:
        smb_info = summary["services"].get(445, {}).get("smb_info", {})
        smbv1 = smb_info.get("smbv1_enabled", False)
        signing = smb_info.get("signing_required", False)
        version = smb_info.get("smb_version", "Unknown")
        
        # Dynamic Risk Calculation & Factors
        risk = 7.0
        factors = {"service_exposed": 4.0, "configuration": 3.0}
        
        # Dynamic Recommendation
        reco = "Restrict SMB to trusted hosts. Verify current patch level. Disable SMB entirely if unused."
        
        if smbv1: 
            risk += 2.0
            factors["protocol"] = 2.0
            reco += " Disable SMBv1 immediately."
            
        if not signing: 
            risk += 1.0
            factors["authentication"] = 1.0
            reco += " Enable SMB signing where compatibility permits to reduce relay attack risk."
        
        evidence_list = [
            "TCP port 445 open",
            f"SMB Version: {version}",
            f"SMBv1 Enabled: {'Yes' if smbv1 else 'No'}",
            f"Signing Required: {'Yes' if signing else 'No'}"
        ]
        
        findings.append(Finding(
            id="NET-003", title="SMB exposed", severity="high" if risk >= 8.0 else "medium",
            category="exposed_service", confidence="high",
            port=445, service="SMB",
            description="SMB is exposed. Risk depends on dialect and signing configuration.",
            evidence=evidence_list,
            recommendation=reco,
            risk_score=min(10.0, risk),
            risk_factors=factors
        ))
        
    if 139 in summary["open_ports"]:
        findings.append(Finding(
            id="NET-004", title="NetBIOS exposed", severity="medium",
            category="exposed_service", confidence="confirmed",
            port=139, service="NetBIOS-SSN",
            description="Legacy NetBIOS session service, generally superseded by SMB directly over 445.",
            evidence=["TCP port 139 open"],
            recommendation="Disable NetBIOS over TCP/IP if modern SMB direct-hosting is sufficient.",
            risk_score=4.5,
            risk_factors={"service_exposed": 3.0, "configuration": 1.5}
        ))
    return findings

_HTTP_HEADER_CHECKS = [
    ("NET-007", "x_frame_options", "Missing X-Frame-Options header",
     "Add X-Frame-Options (or a frame-ancestors CSP directive) for clickjacking protection.", None),
    ("NET-008", "content_security_policy", "Missing Content-Security-Policy header",
     "Add a Content-Security-Policy header to reduce XSS/injection blast radius.", None),
    ("NET-009", "strict_transport_security", "Missing Strict-Transport-Security header",
     "Add HSTS to force browsers to use HTTPS for future requests to this host.", 443),
    ("NET-010", "x_content_type_options", "Missing X-Content-Type-Options header",
     "Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.", None),
]

def rule_http_missing_headers(summary):
    findings = []
    for port, svc_evidence in summary["services"].items():
        headers = svc_evidence.get("headers")
        if not headers:
            continue

        for finding_id, header_key, description, recommendation, required_port in _HTTP_HEADER_CHECKS:
            if required_port is not None and port != required_port:
                continue
            if not headers.get(header_key):
                findings.append(Finding(
                    id=finding_id, title=description, severity="low",
                    category="misconfiguration", confidence="confirmed",
                    port=port, service=svc_evidence["name"],
                    description=description,
                    evidence=[f"HTTP response received on port {port}", f"Header not present: {header_key.replace('_', '-')}"],
                    recommendation=recommendation, risk_score=2.5,
                    risk_factors={"configuration": 2.5}
                ))
    return findings

RULES = [
    rule_telnet_open,
    rule_ftp_plaintext,
    rule_smb_netbios_exposed,
    rule_rdp_exposed,
    rule_dns_interception,
    rule_http_missing_headers,
]

HIGH_RISK_PORTS = {21, 23, 139, 445, 3389}

def evaluate_security(summary):
    findings = []
    for rule in RULES:
        findings.extend(rule(summary))
    return findings


# ------------------------------------------------------------------
# CORE NETWORKING FUNCTIONS
# ------------------------------------------------------------------
def get_network_info():
    """Automatically detects local IP, interface and subnet."""
    try:
        route = scapy.conf.route.route("0.0.0.0")
        iface_name = route[0]
        local_ip = route[3]
        subnet = ".".join(local_ip.split(".")[:3]) + ".0/24"
        return subnet, iface_name, local_ip
    except Exception as e:
        print(f"[-] Network detection failed: {e}")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
            subnet = ".".join(local_ip.split(".")[:3]) + ".0/24"
            return subnet, scapy.conf.iface, local_ip
        except Exception as e2:
            print(f"[-] Fallback detection failed: {e2}")
            return "192.168.1.0/24", scapy.conf.iface, "192.168.1.x"

def discover_devices(ip_range, active_iface):
    """Send ARP requests to discover active devices and their MAC addresses."""
    print(f"[*] Discovering devices on {ip_range}")
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request

    answered_list = scapy.srp(
        arp_request_broadcast,
        timeout=2,
        verbose=False,
        iface=active_iface
    )[0]

    discovered = {}
    for element in answered_list:
        ip = element[1].psrc
        mac = element[1].hwsrc
        discovered[ip] = mac
        print(f"[+] Found {ip} - {mac}")

    return discovered

def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "Unknown"

def scan_ports(ip, ports):
    open_ports = []
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
        except Exception:
            pass
    return open_ports


# ------------------------------------------------------------------
# SERVICE + VERSION DETECTION
# ------------------------------------------------------------------
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS-SSN",
    443: "HTTPS", 445: "SMB", 3389: "RDP", 8080: "HTTP-Alt",
}

VERSION_PATTERNS = [
    re.compile(r"SSH-\d\.\d-(?P<ver>[\w.\-_]+)"),                     
    re.compile(r"Server:\s*(?P<ver>[^\r\n]+)", re.IGNORECASE),        
    re.compile(r"220[- ].*?(?P<ver>[A-Za-z0-9_.\-]+ \d[\w.\-]*)"),    
    re.compile(r"\+OK.*?(?P<ver>[A-Za-z0-9_.\-]+ \d[\w.\-]*)"),       
]

def _extract_version(banner):
    for pattern in VERSION_PATTERNS:
        match = pattern.search(banner)
        if match:
            return match.group("ver").strip()
    return None

def _grab_banner(ip, port, timeout=1.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            data = sock.recv(1024)
            return data.decode(errors="ignore").strip()
    except Exception:
        return ""

def _probe_http(ip, port, timeout=1.5, use_tls=False):
    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect((ip, port))

        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  
            sock = ctx.wrap_socket(raw_sock)
        else:
            sock = raw_sock

        request = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
        sock.sendall(request.encode())
        data = sock.recv(2048)
        sock.close()
        return data.decode(errors="ignore")
    except Exception:
        return ""

def _parse_http_headers(raw_response):
    header_dict = {}
    for line in raw_response.split("\r\n")[1:]:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        header_dict[key.strip().lower()] = value.strip()

    return {
        "server": header_dict.get("server"),
        "strict_transport_security": "strict-transport-security" in header_dict,
        "content_security_policy": "content-security-policy" in header_dict,
        "x_frame_options": "x-frame-options" in header_dict,
        "x_content_type_options": "x-content-type-options" in header_dict,
    }

def validate_dns_service(ip, timeout=1.5, query_domain="example.com"):
    """
    Sends DNS queries to verify genuine resolution vs interception/captive portals.
    Returns (status: str, detail: str)
    """
    try:
        # Standard query
        query_std = scapy.DNS(rd=1, qd=scapy.DNSQR(qname=query_domain))
        
        # NXDOMAIN query to catch captive portals / wildcard interception
        rand_sub = f"nx-{random.randint(10000, 99999)}.example.com"
        query_nx = scapy.DNS(rd=1, qd=scapy.DNSQR(qname=rand_sub))
        
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            
            # Send standard query
            sock.sendto(bytes(query_std), (ip, 53))
            data_std, _ = sock.recvfrom(512)
            resp_std = scapy.DNS(data_std)
            
            # Send fake query
            sock.sendto(bytes(query_nx), (ip, 53))
            data_nx, _ = sock.recvfrom(512)
            resp_nx = scapy.DNS(data_nx)
            
        if resp_nx.ancount > 0:
            hijack_ip = resp_nx.an.rdata if hasattr(resp_nx.an, 'rdata') else "unknown"
            return "intercepted", f"Forged NXDOMAIN responses detected (redirects to {hijack_ip})"
            
        if resp_std.ancount > 0:
            return "genuine", "Valid UDP DNS resolver"
            
        return "unresponsive", "UDP response received but no answers"

    except socket.timeout:
        return "tcp-only", "No UDP response (likely a proxy, firewall, or TCP-only service)"
    except Exception as e:
        return "error", f"Validation error: {type(e).__name__}"

def enumerate_smb(ip, port=445, timeout=1.5):
    """
    Probes SMB to detect dialects and signing requirements using a raw Negotiate Protocol Request.
    """
    results = {
        "smbv1_enabled": False,
        "smb_version": "Unknown",
        "signing_required": False
    }
    
    # Raw SMBv1 Negotiate Request (NT LM 0.12)
    smb1_negotiate = bytes.fromhex(
        "0000002f"          # Length: 47 bytes
        "ff534d42"          # SMB Header: \xffSMB
        "7200000000180128"  # Command: Negotiate (0x72)
        "0000000000000000"
        "0000000000000000"
        "00000000"
        "00"                # Word Count
        "0c00"              # Byte Count (12)
        "024e54204c4d2030"  # Dialect: NT LM 0.12
        "2e313200"
    )
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.sendall(smb1_negotiate)
            resp = sock.recv(1024)
            
            if resp and len(resp) > 4:
                if b"\xffSMB" in resp:
                    results["smbv1_enabled"] = True
                    results["smb_version"] = "SMBv1"
                    if len(resp) >= 40:
                        sec_mode = resp[39]
                        if sec_mode & 0x08:  # 0x08 = Require Signing in SMB1
                            results["signing_required"] = True
                elif b"\xfeSMB" in resp:
                    results["smb_version"] = "SMBv2/3"
                    if len(resp) >= 70:
                        sec_mode = resp[68]
                        if sec_mode & 0x02:  # 0x02 = Require Signing in SMB2+
                            results["signing_required"] = True
    except Exception:
        pass
        
    return results

def detect_service(ip, port, timeout=1.5):
    service_name = COMMON_SERVICES.get(port, "Unknown")
    banner = _grab_banner(ip, port, timeout)

    if not banner and port in (80, 8080):
        banner = _probe_http(ip, port, timeout, use_tls=False)
    elif not banner and port == 443:
        banner = _probe_http(ip, port, timeout, use_tls=True)

    version = _extract_version(banner) if banner else None

    if banner.startswith("SSH-"):
        service_name = "SSH"
    elif "FTP" in banner[:20].upper() or banner.startswith("220"):
        service_name = service_name if service_name != "Unknown" else "FTP/SMTP-family"

    if version:
        confidence = "high"
    elif banner:
        confidence = "medium"
    else:
        confidence = "low"

    headers = None
    if port in (80, 443, 8080) and banner.startswith("HTTP/"):
        headers = _parse_http_headers(banner)

    clean_banner = "".join(ch for ch in banner if ch.isprintable())
    clean_banner = re.sub(r"\s+", " ", clean_banner).strip()[:200]

    return {
        "name": service_name,
        "version": version,
        "banner": clean_banner if clean_banner else None,
        "confidence": confidence,
        "headers": headers,
    }


# ------------------------------------------------------------------
# OS FINGERPRINTING
# ------------------------------------------------------------------
TTL_GUESSES = [(64, "Linux/Unix/macOS"), (128, "Windows"), (255, "Network device / Solaris / AIX")]

def fingerprint_os(ip, open_ports, active_iface, timeout=1.5, retries=1):
    ttl = None
    window = None
    error_detail = None

    for attempt in range(retries + 1):
        with SCAPY_LOCK:
            try:
                if open_ports:
                    pkt = scapy.IP(dst=ip) / scapy.TCP(dport=open_ports[0], flags="S")
                    resp = scapy.sr1(pkt, timeout=timeout, verbose=False, iface=active_iface)
                    if resp and resp.haslayer(scapy.TCP):
                        ttl = resp[scapy.IP].ttl
                        window = resp[scapy.TCP].window
                        if resp[scapy.TCP].flags == "SA":
                            rst = scapy.IP(dst=ip) / scapy.TCP(
                                dport=open_ports[0], sport=resp[scapy.TCP].dport, flags="R",
                                seq=resp[scapy.TCP].ack
                            )
                            scapy.send(rst, verbose=False, iface=active_iface)
                else:
                    resp = scapy.sr1(scapy.IP(dst=ip) / scapy.ICMP(), timeout=timeout,
                                      verbose=False, iface=active_iface)
                    if resp and resp.haslayer(scapy.IP):
                        ttl = resp[scapy.IP].ttl
            except PermissionError as e:
                error_detail = f"permission denied opening raw socket ({e}) -- rerun with sudo/admin"
                break  
            except OSError as e:
                error_detail = f"OS-level socket error ({e})"
                break
            except Exception as e:
                error_detail = f"{type(e).__name__}: {e}"
                break

        if ttl is not None:
            break  

    if ttl is None:
        reason = error_detail if error_detail else f"no response after {retries + 1} attempt(s) on iface={active_iface} (timeout or filtered)"
        return "Unknown", reason, "n/a"

    best_guess = min(TTL_GUESSES, key=lambda pair: abs(pair[0] - ttl) if ttl <= pair[0] else float("inf"))
    hop_estimate = best_guess[0] - ttl
    confidence = "high" if hop_estimate <= 1 else ("medium" if hop_estimate <= 4 else "low")

    detail = f"TTL={ttl} (~{hop_estimate} hop{'s' if hop_estimate != 1 else ''}), confidence={confidence}"
    if window:
        detail += f", window={window}"

    return best_guess[1], detail, confidence

def analyze_host(ip, mac, ports, active_iface):
    hostname = get_hostname(ip)
    vendor = get_vendor(mac)
    open_ports = scan_ports(ip, ports)

    services = {}  
    service_lines = []
    dns_validated = None  
    dns_detail = None

    for port in open_ports:
        evidence = detect_service(ip, port)
        port_str = f"{port}/tcp"
        version_str = evidence["version"] if evidence["version"] else "(undetermined)"

        if port == 53:
            dns_status, dns_detail = validate_dns_service(ip)
            evidence["dns_status"] = dns_status
            evidence["dns_detail"] = dns_detail
            summary_dns_status = dns_status
            summary_dns_detail = dns_detail
            
            if dns_status == "genuine":
                service_lines.append(f"    {port_str:<8} {evidence['name']:<12} version: {version_str}  [{dns_detail}]")
            else:
                service_lines.append(f"    {port_str:<8} {evidence['name']:<12} UNVERIFIED  [{dns_detail}]")
                
        elif port == 445:
            smb_info = enumerate_smb(ip)
            evidence["smb_info"] = smb_info
            smb_notes = f"SMBv1: {'Yes' if smb_info['smbv1_enabled'] else 'No'}, Signing: {'Req' if smb_info['signing_required'] else 'Disabled'}"
            service_lines.append(f"    {port_str:<8} {evidence['name']:<12} version: {smb_info['smb_version']}  [{smb_notes}]")
            
        else:
            evidence_note = f" (from banner: {evidence['banner']})" if evidence["banner"] and evidence["version"] else ""
            service_lines.append(f"    {port_str:<8} {evidence['name']:<12} version: {version_str}{evidence_note}")

        services[port] = evidence

    os_guess, os_detail, os_confidence = fingerprint_os(ip, open_ports, active_iface)

    summary = {
        "ip": ip,
        "mac": mac,
        "vendor": vendor,
        "hostname": hostname,
        "os_guess": os_guess,
        "os_confidence": os_confidence,
        "open_ports": open_ports,
        "services": services,
        "dns_validated": dns_validated if 53 in open_ports else None,
        "dns_detail": dns_detail if 53 in open_ports else None,
        "dns_status": summary_dns_status if 'summary_dns_status' in locals() else None,
    }

    findings = evaluate_security(summary)
    summary["findings"] = findings

    result_str = f"Target: {ip}\n"
    result_str += f"MAC:    {mac}\n"
    result_str += f"Vendor: {vendor}\n"
    result_str += f"Host:   {hostname}\n"
    result_str += f"OS:     {os_guess}  [{os_detail}]\n"

    if open_ports:
        result_str += "Open Ports / Services:\n" + "\n".join(service_lines) + "\n"
    else:
        result_str += "Open:   None found in common list\n"

    if findings:
        result_str += "Security Findings:\n"
        for f in findings:
            result_str += f"    [{f.severity.upper():<6}] {f.id}  {f.port}/{f.service}  risk={f.risk_score}/10: {f.description}\n"
            result_str += f"             -> {f.recommendation}\n"

    result_str += "-" * 60
    return result_str, summary


# ------------------------------------------------------------------
# REPORTING & DIFF FUNCTIONS
# ------------------------------------------------------------------
def print_summary(results, elapsed_seconds):
    total_hosts = len(results)
    os_counts = {}                 
    os_confidence_counts = {}      
    port_service_counts = {}       
    hosts_no_open_ports = []

    for r in results:
        os_name = r["os_guess"]
        conf = r.get("os_confidence", "n/a")

        os_counts[os_name] = os_counts.get(os_name, 0) + 1
        os_confidence_counts.setdefault(os_name, {})
        os_confidence_counts[os_name][conf] = os_confidence_counts[os_name].get(conf, 0) + 1

        if not r["open_ports"]:
            hosts_no_open_ports.append(r["ip"])

        for port, evidence in r["services"].items():
            key = (port, evidence["name"])
            port_service_counts[key] = port_service_counts.get(key, 0) + 1

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Hosts scanned:        {total_hosts}")
    print(f"Total scan time:      {elapsed_seconds:.1f}s")

    print("\nOS breakdown (with fingerprint confidence):")
    for os_name, count in sorted(os_counts.items(), key=lambda kv: -kv[1]):
        conf_breakdown = os_confidence_counts[os_name]
        conf_order = ["high", "medium", "low", "n/a"]
        conf_str = ", ".join(
            f"{level}: {conf_breakdown[level]}"
            for level in conf_order
            if level in conf_breakdown
        )
        print(f"    {os_name:<25} {count:<3} ({conf_str})")

    print("\nMost common open services (network-wide):")
    if port_service_counts:
        ranked = sorted(port_service_counts.items(), key=lambda kv: -kv[1])
        for (port, name), count in ranked[:10]:
            print(f"    {port}/tcp  {name:<12} on {count} host(s)")
    else:
        print("    None found.")

    print(f"\nHosts with no open ports in scan list: {len(hosts_no_open_ports)}")
    for ip in hosts_no_open_ports:
        print(f"    {ip}")

    print("\nSecurity findings:")
    severity_order = ["high", "medium", "low", "info"]
    findings_by_severity = {s: [] for s in severity_order}
    for r in results:
        for f in r.get("findings", []):
            findings_by_severity[f.severity].append((r["ip"], f))

    total_findings = sum(len(v) for v in findings_by_severity.values())
    if total_findings == 0:
        print("    None of the current rule set matched. Note: this checks for a small,")
        print("    fixed set of commonly risky configurations -- it is not a vulnerability")
        print("    scan and an absence of findings here is not a clean bill of health.")
    else:
        for severity in severity_order:
            items = findings_by_severity[severity]
            if not items:
                continue
            print(f"  {severity.upper()} ({len(items)}):")
            for ip, f in items:
                print(f"    {ip:<16} {f.id}  {f.port}/{f.service}  risk={f.risk_score}/10: {f.description}")
                print(f"    {'':<16} -> {f.recommendation}")

    print("=" * 60)

def save_results(results, target_subnet, elapsed_seconds, output_dir="scan_results", scanner_name="NetGuard"):
    os.makedirs(output_dir, exist_ok=True)
    timestamp_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
    filename_ts = time.strftime("%Y%m%d_%H%M%S")

    assets = []
    for r in results:
        services_list = [
            {"port": port, **evidence}
            for port, evidence in sorted(r["services"].items())
        ]
        findings_list = [asdict(f) for f in r.get("findings", [])]

        assets.append({
            "hostname": r["hostname"],
            "ip": r["ip"],
            "mac": r["mac"],
            "vendor": r.get("vendor", "Unknown"),
            "os": r["os_guess"],
            "os_confidence": r.get("os_confidence", "n/a"),
            "services": services_list,
            "findings": findings_list,
        })

    output = {
        "scan_metadata": {
            "time": timestamp_iso,
            "scanner": scanner_name,
            "target_subnet": target_subnet,
            "duration_seconds": round(elapsed_seconds, 1),
            "host_count": len(assets),
        },
        "assets": assets,
    }

    filepath = os.path.join(output_dir, f"scan_{filename_ts}.json")
    try:
        with open(filepath, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n[+] JSON results written to {filepath}")
        return filepath
    except Exception as e:
        print(f"[!] Failed to write JSON results: {e}")
        return None

def load_previous_scan(output_dir="scan_results"):
    if not os.path.isdir(output_dir):
        return None

    scan_files = sorted(
        f for f in os.listdir(output_dir)
        if f.startswith("scan_") and f.endswith(".json")
    )
    if not scan_files:
        return None

    latest_path = os.path.join(output_dir, scan_files[-1])
    try:
        with open(latest_path) as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Could not load previous scan ({latest_path}): {e}")
        return None

def compare_scans(previous, current_results):
    if previous is None:
        return None

    prev_by_mac = {a["mac"].lower(): a for a in previous.get("assets", [])}
    curr_by_mac = {r["mac"].lower(): r for r in current_results}

    new_devices = []
    ip_changes = []
    service_changes = []

    for mac, curr in curr_by_mac.items():
        if mac not in prev_by_mac:
            new_devices.append({"mac": curr["mac"], "ip": curr["ip"], "hostname": curr["hostname"]})
            continue

        prev = prev_by_mac[mac]

        if prev.get("ip") != curr["ip"]:
            ip_changes.append({
                "mac": curr["mac"], "hostname": curr["hostname"],
                "previous_ip": prev.get("ip"), "current_ip": curr["ip"],
            })

        prev_ports = {s["port"]: s["name"] for s in prev.get("services", [])}
        curr_ports = {port: evidence["name"] for port, evidence in curr["services"].items()}

        added = {p: n for p, n in curr_ports.items() if p not in prev_ports}
        removed = {p: n for p, n in prev_ports.items() if p not in curr_ports}

        if added or removed:
            service_changes.append({
                "mac": curr["mac"], "hostname": curr["hostname"], "ip": curr["ip"],
                "previous_services": [f"{p}/tcp {n}" for p, n in sorted(prev_ports.items())],
                "current_services": [f"{p}/tcp {n}" for p, n in sorted(curr_ports.items())],
                "new_open_ports": [f"{p}/tcp {n}" for p, n in sorted(added.items())],
                "closed_ports": [f"{p}/tcp {n}" for p, n in sorted(removed.items())],
                "new_exposures": [f"{n}" for p, n in sorted(added.items()) if p in HIGH_RISK_PORTS],
            })

    missing_devices = [
        {"mac": a["mac"], "ip": a.get("ip"), "hostname": a.get("hostname")}
        for mac, a in prev_by_mac.items() if mac not in curr_by_mac
    ]

    return {
        "new_devices": new_devices,
        "missing_devices": missing_devices,
        "ip_changes": ip_changes,
        "service_changes": service_changes,
    }

def print_asset_changes(diff):
    print("\n" + "=" * 60)
    print("ASSET CHANGES (vs previous scan)")
    print("=" * 60)

    if diff is None:
        print("    No previous scan found -- this run is the new baseline.")
        print("=" * 60)
        return

    has_changes = any([diff["new_devices"], diff["missing_devices"], diff["ip_changes"], diff["service_changes"]])
    if not has_changes:
        print("    No changes detected since previous scan.")
        print("=" * 60)
        return

    for d in diff["new_devices"]:
        print("NEW DEVICE:")
        print(f"    Hostname: {d['hostname']}")
        print(f"    MAC:      {d['mac']}")
        print(f"    IP:       {d['ip']}\n")

    for d in diff["missing_devices"]:
        print("DEVICE NO LONGER RESPONDING:")
        print(f"    Hostname:      {d['hostname']}")
        print(f"    MAC:           {d['mac']}")
        print(f"    Last known IP: {d['ip']}\n")

    for d in diff["ip_changes"]:
        print("IP CHANGED (DHCP event):")
        print(f"    Hostname: {d['hostname']}")
        print(f"    MAC:      {d['mac']}")
        print(f"    {d['previous_ip']} -> {d['current_ip']}\n")

    for d in diff["service_changes"]:
        print("SERVICE CHANGE:")
        print(f"    Device: {d['hostname']}")
        print(f"    MAC:    {d['mac']}")
        print("    Previous:")
        for s in d["previous_services"]:
            print(f"        {s}")
        print("    Current:")
        for s in d["current_services"]:
            print(f"        {s}")
        if d["new_exposures"]:
            print("    New exposure:")
            for name in d["new_exposures"]:
                print(f"        {name} detected")
        if d["closed_ports"]:
            print("    Closed since last scan:")
            for s in d["closed_ports"]:
                print(f"        {s}")
        print()

    print("=" * 60)

def confirm_authorization(target_subnet):
    print("=" * 60)
    print("AUTHORIZATION REQUIRED")
    print(f"This will actively probe every host on {target_subnet},")
    print("including service banner grabs and OS fingerprint probes.")
    print("Only run this against networks you own or are explicitly")
    print("authorized to test.")
    print("=" * 60)
    answer = input("Type 'yes' to confirm you are authorized to scan this network: ").strip().lower()
    if answer != "yes":
        print("[-] Authorization not confirmed. Exiting.")
        return False

    try:
        with open("scan_log.txt", "a") as log:
            log.write(f"{time.ctime()} - Authorized scan started on {target_subnet}\n")
    except Exception as e:
        print(f"[!] Could not write scan log: {e}")

    return True

def main():
    print("Initializing Network Scanner...")

    if not _VENDOR_LOOKUP_AVAILABLE:
        print("[!] 'manuf' not installed -- MAC vendor lookup will report 'Unknown'.")
        print("    Install with: pip install manuf")

    target_subnet, active_iface, local_ip = get_network_info()

    print("=" * 60)
    print(f"[*] Local IP Detected: {local_ip}")
    print(f"[*] Target Subnet:     {target_subnet}")
    print(f"[*] Active Interface:  {active_iface}")
    print("=" * 60)

    if not confirm_authorization(target_subnet):
        return

    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389, 8080]
    max_threads = 20
    all_devices = {}

    for i in range(3):
        print(f"\n--- Discovery Scan {i + 1}/3 ---")
        current_scan = discover_devices(target_subnet, active_iface)

        new_devices = 0
        for ip, mac in current_scan.items():
            if ip not in all_devices:
                all_devices[ip] = mac
                new_devices += 1

        print(f"Found {len(current_scan)} active devices ({new_devices} new).")

        if i < 2:
            print("Waiting 10 seconds before the next sweep...")
            time.sleep(10)

    print(f"\nDiscovery complete. Found {len(all_devices)} unique devices total.")
    print("=" * 60)

    if len(all_devices) == 0:
        print("No devices found. Ensure you are running this script with Administrator/sudo privileges!")
        return

    print("Starting threaded deep scan (Hostnames, Ports, Services, Versions, OS)...\n")

    scan_start = time.time()
    all_results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_ip = {}
        for ip, mac in all_devices.items():
            future = executor.submit(
                analyze_host,
                ip,
                mac,
                common_ports,
                active_iface
            )
            future_to_ip[future] = ip

        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                report, summary = future.result()
                print(report)
                all_results.append(summary)
            except Exception as exc:
                print(f"{ip} generated an exception: {exc}")

    elapsed = time.time() - scan_start
    print_summary(all_results, elapsed)

    previous_scan = load_previous_scan()
    diff = compare_scans(previous_scan, all_results)
    print_asset_changes(diff)

    json_file = save_results(
        all_results,
        target_subnet,
        elapsed
    )

    if json_file:
     print(f"[+] Scan completed: {json_file}")


if __name__ == "__main__":
    main()