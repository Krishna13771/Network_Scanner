import socket
import ssl
import ipaddress
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, init

init(autoreset=True)

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP"
}

# Known vulnerable patterns (kept from your original)
VULN_PATTERNS = {
    "Apache": {"max_version": "2.2.8", "cve": "CVE-2007-6421"},
    "OpenSSH": {"max_version": "7.2p2", "cve": "CVE-2016-10012"},
    "vsFTPd": {"version": "2.3.4", "cve": "CVE-2011-2523"}
}

# Service signature patterns (regex -> friendly name).
SERVICE_SIGNATURES = {
    r"apache(?:/|\s)(\d+(\.\d+)*)": "Apache",
    r"nginx(?:/|\s)?(\d+(\.\d+)*)?": "nginx",
    r"microsoft-iis(?:/|\s)?(\d+(\.\d+)*)?": "Microsoft-IIS",
    r"iis/(\d+(\.\d+)*)": "Microsoft-IIS",
    r"openssh[_-]?([\d\.p]+)": "OpenSSH",
    r"vsftpd(?:\s|/)?(\d+(\.\d+)*)": "vsFTPd",
    r"mysql(?:\s|/)?([\d\.]+)": "MySQL",
    r"mariadb(?:\s|/)?([\d\.]+)": "MariaDB",
    r"windows.*microsoft": "Windows",
    r"freebsd": "FreeBSD",
    r"cisco": "Cisco",
    r"junos|juniper": "Juniper",
    r"rdesktop|rdp|ms-rdp": "RDP",
    r"samba|smbd": "Samba",
}

def version_leq(v1, v2):
    """Compare two version strings numerically."""
    def parse(v):
        parts = re.findall(r'\d+|[A-Za-z]+', v)
        parsed = []
        for p in parts:
            if p.isdigit():
                parsed.append(int(p))
            else:
                parsed.append(p)
        return parsed
    return parse(v1) <= parse(v2)

def match_service_signature(banner):
    """Return a detected service signature name and extracted version (if any)."""
    if not banner:
        return None, None
    text = banner.lower()
    for pattern, name in SERVICE_SIGNATURES.items():
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            version = None
            if m.groups():
                for g in m.groups():
                    if isinstance(g, str) and re.search(r'\d', g):
                        version = g
                        break
            return name, version
    return None, None

def check_vulnerability(banner):
    """Match banners or signatures to known vulnerable software versions."""
    if not banner:
        return None
    sig_name, version = match_service_signature(banner)
    if sig_name and sig_name in VULN_PATTERNS:
        data = VULN_PATTERNS[sig_name]
        if "max_version" in data and version:
            try:
                if version_leq(version, data["max_version"]):
                    return f"{sig_name} {version} → {data['cve']}"
            except Exception:
                pass
        if "version" in data and version and version == data["version"]:
            return f"{sig_name} {version} → {data['cve']}"
    for name, data in VULN_PATTERNS.items():
        if name.lower() in banner.lower():
            match = re.search(r'(\d+(\.\d+)*\w*)', banner)
            if match:
                version = match.group(1)
                if "max_version" in data and version_leq(version, data["max_version"]):
                    return f"{name} {version} → {data['cve']}"
                if "version" in data and version == data["version"]:
                    return f"{name} {version} → {data['cve']}"
    return None

def grab_banner(ip, port):
    """Try to capture the service banner from an open port."""
    try:
        with socket.create_connection((ip, port), timeout=2) as s:
            if port == 443:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                try:
                    with context.wrap_socket(s, server_hostname=ip) as ssock:
                        ssock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                        return ssock.recv(2048).decode(errors="ignore").strip()
                except Exception:
                    return None
            else:
                try:
                    if port in (80, 8080, 8000):
                        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    else:
                        s.sendall(b"\r\n")
                    return s.recv(2048).decode(errors="ignore").strip()
                except Exception:
                    try:
                        return s.recv(2048).decode(errors="ignore").strip()
                    except Exception:
                        return None
    except Exception:
        return None

def scan_port(ip, port):
    """Scan a single port on a host. Returns (port, service, banner, signature, signature_version, vuln)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.7)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                banner = grab_banner(ip, port)
                sig_name, sig_version = match_service_signature(banner or "")
                vuln = check_vulnerability(banner or "")
                return (port, service, banner, sig_name, sig_version, vuln)
    except Exception:
        pass
    return None

def detect_os(open_ports, banners, signatures):
    """Heuristic OS fingerprinting based on ports, banners, and service signatures."""
    ports = set(open_ports)
    banner_text = " ".join([b.lower() for b in banners if b])
    sig_set = set([s.lower() for s in signatures if s])

    if 445 in ports or 139 in ports:
        if 3389 in ports:
            return "Windows (SMB + RDP detected)"
        return "Windows (SMB/NetBIOS detected)"
    if 3389 in ports and 22 not in ports:
        return "Windows (RDP detected)"
    if any("microsoft-iis" in s for s in sig_set) or "windows" in banner_text or "microsoft" in banner_text:
        return "Windows (banner indicates Windows/IIS)"

    if 22 in ports:
        for distro in ["ubuntu", "debian", "centos", "red hat", "fedora", "amazon linux", "arch"]:
            if distro in banner_text:
                return f"Linux ({distro.title()} detected)"
        if any(s in sig_set for s in ["nginx", "apache", "mysql", "mariadb", "samba"]):
            return "Linux/Unix (SSH + server services detected)"
        return "Unix-like (SSH detected)"

    if any(x in banner_text for x in ["cisco", "ios", "nx-os", "nxos", "juniper", "junos"]):
        return "Network device (Cisco/Juniper/etc.)"

    if 23 in ports or "busybox" in banner_text:
        return "Possibly IoT/Embedded (Telnet/BusyBox detected)"

    if 3306 in ports and not (445 in ports or 3389 in ports):
        if any(x in banner_text for x in ["mysql", "mariadb"]):
            return "Likely Linux (MySQL/MariaDB detected)"

    if any(x in banner_text for x in ["freebsd", "openbsd", "netbsd"]):
        return "BSD"

    return "Unknown"

def scan_host(ip):
    """Scan all common ports for one IP and print live results."""
    print(Fore.CYAN + f"\n[>] Scanning {ip}")
    open_ports, banners, port_results, signatures = [], [], [], []

    with ThreadPoolExecutor(max_workers=30) as executor:
        futures = {executor.submit(scan_port, ip, port): port for port in COMMON_PORTS}
        for future in as_completed(futures):
            result = future.result()
            if result:
                port, service, banner, sig_name, sig_version, vuln = result
                open_ports.append(port)
                banners.append(banner or "")
                signatures.append(sig_name or "")
                port_results.append({
                    "port": port,
                    "service": service,
                    "banner": banner,
                    "signature": sig_name,
                    "signature_version": sig_version,
                    "vulnerability": vuln
                })

    if not port_results:
        print(Fore.YELLOW + "  [-] No common open ports found.")
        return {"ip": ip, "os": "Unknown", "ports": []}

    os_guess = detect_os(open_ports, banners, signatures)
    print(Fore.MAGENTA + f"  [🧠] OS Guess: {os_guess}")

    for p in sorted(port_results, key=lambda x: x["port"]):
        print(Fore.GREEN + f"  [+] Port {p['port']} ({p['service']}) is open")
        if p["banner"]:
            print(Fore.YELLOW + f"    [>] Banner: {p['banner']}")
        if p["signature"]:
            sv = f" ({p['signature_version']})" if p["signature_version"] else ""
            print(Fore.CYAN + f"    [🔎] Signature: {p['signature']}{sv}")
        if p["vulnerability"]:
            print(Fore.RED + f"    [!] Vulnerable: {p['vulnerability']}")

    return {"ip": ip, "os": os_guess, "ports": port_results}

def main():
    print(Fore.CYAN + "\n[⚡] Multi-Threaded Network Scanner with OS Fingerprinting + Signatures\n")
    target_network = input("Enter network (CIDR, e.g. 192.168.1.0/24): ").strip()

    try:
        network = ipaddress.ip_network(target_network, strict=False)
    except ValueError:
        print(Fore.RED + "Invalid CIDR format.")
        return

    start_time = datetime.now()
    summaries = []

    with ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_host, str(host)): host for host in network.hosts()}
        for future in as_completed(futures):
            result = future.result()
            if result:
                summaries.append(result)

    duration = datetime.now() - start_time
    print(Fore.CYAN + f"\n[✔] Scan completed in {duration}\n")
    print(Fore.CYAN + "Summary:")
    for s in summaries:
        ports_list = ", ".join(str(p["port"]) for p in s["ports"]) if s["ports"] else "none"
        print(f"  - {s['ip']}: OS={s['os']}, open_ports=[{ports_list}]")

if __name__ == "__main__":
    main()
