#!/usr/bin/env python3
"""Network collector - gathers network info and stores it in JSON."""

import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone


DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "collections.json")

# Known certificate issuers for TLS interception detection.
# If the issuer org for these hosts doesn't match, traffic is likely being intercepted.
TLS_CHECK_HOSTS = {
    "www.google.com": "Google Trust Services",
    "www.mozilla.org": "Let's Encrypt",
}


def status(msg):
    """Print a status message that overwrites the current line."""
    sys.stdout.write(f"\r\033[K  >> {msg}")
    sys.stdout.flush()


def status_done(msg):
    """Finish a status line."""
    sys.stdout.write(f"\r\033[K  >> {msg}\n")
    sys.stdout.flush()


def get_local_interfaces():
    """Parse `ip a` output to extract interface names, IPs, and MAC addresses."""
    result = subprocess.run(["ip", "a"], capture_output=True, text=True)
    interfaces = []
    current = None

    for line in result.stdout.splitlines():
        iface_match = re.match(r"^\d+:\s+(\S+?):", line)
        if iface_match:
            if current:
                interfaces.append(current)
            current = {"name": iface_match.group(1), "ipv4": [], "ipv6": [], "mac": None}
            continue

        if current is None:
            continue

        line = line.strip()

        mac_match = re.match(r"link/ether\s+([0-9a-f:]+)", line)
        if mac_match:
            current["mac"] = mac_match.group(1)

        ipv4_match = re.match(r"inet\s+(\S+)", line)
        if ipv4_match:
            current["ipv4"].append(ipv4_match.group(1))

        ipv6_match = re.match(r"inet6\s+(\S+)", line)
        if ipv6_match:
            current["ipv6"].append(ipv6_match.group(1))

    if current:
        interfaces.append(current)

    return interfaces


def get_public_ip_info():
    """Get public IP and geolocation via ip-api.com (free, no key needed)."""
    try:
        req = urllib.request.Request(
            "http://ip-api.com/json/?fields=query,country,countryCode,city,isp,as",
            headers={"User-Agent": "network-collector/1.0"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


def get_ssid():
    """Try to get the current Wi-Fi SSID."""
    try:
        result = subprocess.run(
            ["iwgetid", "-r"], capture_output=True, text=True, timeout=3
        )
        ssid = result.stdout.strip()
        return ssid if ssid else None
    except Exception:
        return None


def get_default_gateway():
    """Get the default gateway from `ip route`."""
    try:
        result = subprocess.run(["ip", "route"], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            if line.startswith("default"):
                parts = line.split()
                gw_idx = parts.index("via") + 1 if "via" in parts else None
                dev_idx = parts.index("dev") + 1 if "dev" in parts else None
                return {
                    "gateway": parts[gw_idx] if gw_idx else None,
                    "device": parts[dev_idx] if dev_idx else None,
                }
    except Exception:
        pass
    return None


def get_dns_servers():
    """Read DNS servers from /etc/resolv.conf."""
    servers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.strip().startswith("nameserver"):
                    servers.append(line.strip().split()[1])
    except Exception:
        pass
    return servers


def get_reverse_dns(ip):
    """Reverse DNS lookup for an IP address."""
    try:
        result = subprocess.run(
            ["host", ip], capture_output=True, text=True, timeout=5
        )
        # "1.2.3.4.in-addr.arpa domain name pointer hostname.example.com."
        for line in result.stdout.splitlines():
            if "domain name pointer" in line:
                return line.split("domain name pointer")[-1].strip().rstrip(".")
    except Exception:
        pass
    return None


def run_speedtest():
    """Run speedtest-cli via nix-shell and return results."""
    status("Running speedtest (this takes ~30s)...")

    # Animate a spinner while the speedtest runs
    done = threading.Event()
    result_holder = {}

    def spin():
        chars = "|/-\\"
        i = 0
        while not done.is_set():
            status(f"Running speedtest {chars[i % len(chars)]}")
            time.sleep(0.2)
            i += 1

    spinner = threading.Thread(target=spin, daemon=True)
    spinner.start()

    try:
        result = subprocess.run(
            ["speedtest-cli", "--json"],
            capture_output=True, text=True, timeout=120,
        )
        done.set()
        spinner.join()

        if result.returncode == 0:
            data = json.loads(result.stdout)
            download_mbps = round(data["download"] / 1_000_000, 2)
            upload_mbps = round(data["upload"] / 1_000_000, 2)
            ping_ms = round(data["ping"], 1)
            server_name = data.get("server", {}).get("name", "unknown")
            status_done(f"Speedtest done: {download_mbps} Mbps down, {upload_mbps} Mbps up, {ping_ms} ms ping")
            return {
                "download_mbps": download_mbps,
                "upload_mbps": upload_mbps,
                "ping_ms": ping_ms,
                "server": server_name,
            }
        else:
            done.set()
            status_done("Speedtest failed")
            return {"error": result.stderr.strip()}
    except subprocess.TimeoutExpired:
        done.set()
        status_done("Speedtest timed out")
        return {"error": "timeout"}
    except Exception as e:
        done.set()
        status_done(f"Speedtest error: {e}")
        return {"error": str(e)}


def check_captive_portal():
    """Detect captive portals by fetching a known URL and checking the response."""
    status("Checking for captive portal...")
    # Android uses this endpoint; it should return 204 with no body
    try:
        req = urllib.request.Request(
            "http://connectivitycheck.gstatic.com/generate_204",
            headers={"User-Agent": "network-collector/1.0"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            code = resp.getcode()
            body = resp.read()
            if code == 204 and len(body) == 0:
                status_done("Captive portal: none detected")
                return {"detected": False}
            else:
                status_done("Captive portal: DETECTED")
                return {"detected": True, "status_code": code, "body_length": len(body)}
    except Exception as e:
        status_done(f"Captive portal check failed: {e}")
        return {"detected": None, "error": str(e)}


def check_tls_interception():
    """Check if TLS traffic is being intercepted by comparing certificate issuers."""
    status("Checking for TLS interception...")
    results = {}

    for host, expected_org in TLS_CHECK_HOSTS.items():
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=host) as conn:
                conn.settimeout(5)
                conn.connect((host, 443))
                cert = conn.getpeercert()

            # Extract issuer organization
            issuer_org = None
            for field in cert.get("issuer", ()):
                for key, value in field:
                    if key == "organizationName":
                        issuer_org = value

            # Get the certificate fingerprint
            cert_der = conn.getpeercert(binary_form=True) if hasattr(conn, 'getpeercert') else None
            intercepted = issuer_org != expected_org if issuer_org else None

            results[host] = {
                "issuer_org": issuer_org,
                "expected_org": expected_org,
                "intercepted": intercepted,
            }
        except Exception as e:
            results[host] = {"error": str(e), "intercepted": None}

    any_intercepted = any(r.get("intercepted") for r in results.values())
    if any_intercepted:
        status_done("TLS interception: WARNING - interception detected!")
    else:
        status_done("TLS interception: none detected")

    return {"hosts": results, "intercepted": any_intercepted}


def scan_gateway_ports(gateway_ip):
    """Scan common ports on the gateway using nmap via nix-shell."""
    if not gateway_ip:
        return {"error": "no gateway"}

    status(f"Scanning gateway {gateway_ip} for open ports...")
    try:
        result = subprocess.run(
            ["nmap", "-T4", "--top-ports", "100", "-oG", "-", gateway_ip],
            capture_output=True, text=True, timeout=60,
        )
        open_ports = []
        for line in result.stdout.splitlines():
            if "Ports:" in line:
                port_section = line.split("Ports:")[1].strip()
                for entry in port_section.split(","):
                    entry = entry.strip()
                    parts = entry.split("/")
                    if len(parts) >= 3 and parts[1] == "open":
                        open_ports.append({
                            "port": int(parts[0]),
                            "protocol": parts[2],
                            "service": parts[4] if len(parts) > 4 else "unknown",
                        })

        status_done(f"Gateway scan: {len(open_ports)} open port(s)")
        return {"gateway": gateway_ip, "open_ports": open_ports}
    except subprocess.TimeoutExpired:
        status_done("Gateway scan timed out")
        return {"gateway": gateway_ip, "error": "timeout"}
    except Exception as e:
        status_done(f"Gateway scan error: {e}")
        return {"gateway": gateway_ip, "error": str(e)}


def detect_nat_type(public_ip, interfaces):
    """Simple NAT detection based on comparing local and public IPs."""
    local_ips = []
    for iface in interfaces:
        for addr in iface["ipv4"]:
            ip = addr.split("/")[0]
            if ip != "127.0.0.1":
                local_ips.append(ip)

    if not public_ip or not local_ips:
        return {"type": "unknown"}

    # Check if any local IP matches the public IP (no NAT)
    if public_ip in local_ips:
        return {"type": "direct", "note": "public IP assigned directly to interface"}

    # Check if local IPs are in private ranges
    private_prefixes = ["10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                        "172.30.", "172.31.", "192.168."]
    is_private = any(
        any(ip.startswith(p) for p in private_prefixes)
        for ip in local_ips
    )

    # Check if gateway itself has a private IP (double NAT indicator)
    # This is a simple heuristic
    if is_private:
        return {
            "type": "nat",
            "local_ips": local_ips,
            "public_ip": public_ip,
            "note": "behind NAT (local IP is private)",
        }

    return {"type": "unknown", "local_ips": local_ips, "public_ip": public_ip}


def collect():
    """Gather all network info into a single snapshot."""
    print("Collecting network info...\n")

    # Basic info first
    status("Gathering interfaces...")
    interfaces = get_local_interfaces()
    status_done("Interfaces collected")

    status("Getting public IP...")
    public = get_public_ip_info()
    public_ip = public.get("query")
    status_done(f"Public IP: {public_ip or 'failed'}")

    ssid = get_ssid()
    gateway = get_default_gateway()
    dns = get_dns_servers()

    # Reverse DNS
    rdns = None
    if public_ip:
        status("Reverse DNS lookup...")
        rdns = get_reverse_dns(public_ip)
        status_done(f"Reverse DNS: {rdns or 'none'}")

    # NAT detection
    nat = detect_nat_type(public_ip, interfaces)

    # Security checks
    captive = check_captive_portal()
    tls = check_tls_interception()
    gateway_scan = scan_gateway_ports(gateway["gateway"] if gateway else None)

    # Speedtest (slowest, run last)
    print()
    speed = run_speedtest()
    print()

    snapshot = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": os.uname().nodename,
        "ssid": ssid,
        "interfaces": interfaces,
        "default_gateway": gateway,
        "dns_servers": dns,
        "public": public,
        "reverse_dns": rdns,
        "nat": nat,
        "captive_portal": captive,
        "tls_interception": tls,
        "gateway_ports": gateway_scan,
        "speedtest": speed,
    }
    return snapshot


def save(snapshot):
    """Append snapshot to the JSON collections file."""
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE) as f:
            data = json.load(f)
    else:
        data = []

    data.append(snapshot)

    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=2)

    return len(data)


def show_snapshot(snap, index=None):
    """Pretty-print a snapshot."""
    header = f"--- Snapshot {index} " if index is not None else "--- "
    header += f"[{snap['timestamp']}] ---"
    print(header)
    print(f"  Hostname: {snap['hostname']}")
    if snap.get("ssid"):
        print(f"  Wi-Fi SSID: {snap['ssid']}")

    gw = snap.get("default_gateway")
    if gw:
        print(f"  Gateway: {gw.get('gateway')} via {gw.get('device')}")

    dns = snap.get("dns_servers")
    if dns:
        print(f"  DNS: {', '.join(dns)}")

    pub = snap.get("public", {})
    if "error" not in pub:
        print(f"  Public IP: {pub.get('query')}")
        if snap.get("reverse_dns"):
            print(f"  Reverse DNS: {snap['reverse_dns']}")
        print(f"  Location: {pub.get('city')}, {pub.get('country')} ({pub.get('countryCode')})")
        print(f"  ISP: {pub.get('isp')}")
        if pub.get("as"):
            print(f"  AS: {pub['as']}")
    else:
        print(f"  Public IP: failed ({pub['error']})")

    # NAT
    nat = snap.get("nat", {})
    if nat.get("type"):
        print(f"  NAT: {nat['type']} - {nat.get('note', '')}")

    # Speedtest
    speed = snap.get("speedtest", {})
    if speed and "error" not in speed:
        print(f"  Speed: {speed['download_mbps']} Mbps down / {speed['upload_mbps']} Mbps up / {speed['ping_ms']} ms ping ({speed.get('server', '')})")
    elif speed and "error" in speed:
        print(f"  Speed: failed ({speed['error']})")

    # Security
    captive = snap.get("captive_portal", {})
    if captive:
        if captive.get("detected"):
            print(f"  Captive Portal: YES")
        elif captive.get("detected") is False:
            print(f"  Captive Portal: no")

    tls = snap.get("tls_interception", {})
    if tls:
        if tls.get("intercepted"):
            print(f"  TLS Interception: WARNING!")
            for host, info in tls.get("hosts", {}).items():
                if info.get("intercepted"):
                    print(f"    {host}: expected '{info['expected_org']}', got '{info['issuer_org']}'")
        elif tls.get("intercepted") is False:
            print(f"  TLS Interception: none")

    gw_ports = snap.get("gateway_ports", {})
    if gw_ports and gw_ports.get("open_ports"):
        ports_str = ", ".join(
            f"{p['port']}/{p['protocol']}({p['service']})"
            for p in gw_ports["open_ports"]
        )
        print(f"  Gateway Open Ports: {ports_str}")
    elif gw_ports and "error" not in gw_ports:
        print(f"  Gateway Open Ports: none found")

    # Interfaces
    for iface in snap.get("interfaces", []):
        if not iface["ipv4"] and not iface["ipv6"]:
            continue
        print(f"  [{iface['name']}] mac={iface['mac']}")
        for addr in iface["ipv4"]:
            print(f"    inet  {addr}")
        for addr in iface["ipv6"]:
            print(f"    inet6 {addr}")
    print()


def cmd_collect():
    snap = collect()
    count = save(snap)
    print("=" * 50)
    show_snapshot(snap)
    print(f"Saved. Total snapshots: {count}")


def cmd_log():
    if not os.path.exists(DATA_FILE):
        print("No collections yet. Run: collect.py collect")
        return
    with open(DATA_FILE) as f:
        data = json.load(f)
    if not data:
        print("No snapshots stored.")
        return
    for i, snap in enumerate(data, 1):
        show_snapshot(snap, i)


def cmd_last():
    if not os.path.exists(DATA_FILE):
        print("No collections yet.")
        return
    with open(DATA_FILE) as f:
        data = json.load(f)
    if data:
        show_snapshot(data[-1], len(data))


def main():
    usage = "Usage: collect.py {collect|log|last}"
    if len(sys.argv) < 2:
        print(usage)
        sys.exit(1)

    cmd = sys.argv[1]
    commands = {
        "collect": cmd_collect,
        "log": cmd_log,
        "last": cmd_last,
    }

    if cmd in commands:
        commands[cmd]()
    else:
        print(f"Unknown command: {cmd}")
        print(usage)
        sys.exit(1)


if __name__ == "__main__":
    main()
