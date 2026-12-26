"""Discovery: inventory THIS computer and (opt-in) probe a network you own, so you do not have to write the inventory by hand.

This is the one part of Anipot that is not purely file-based, so it is fenced in:
  * local inventory only READS system information (platform, memory, interfaces, listening ports);
  * probing other machines needs --network AND --i-own-this-network, refuses anything but private address ranges,
    refuses more than 1024 addresses, and only makes plain TCP connections to a short list of common ports.
    It sends no payloads, tries no logins and exploits nothing. It can miss hosts that filter every probed port.
The result is an inventory.csv that `anipot scan` already understands."""
import concurrent.futures
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
from typing import Dict, List, Optional

MAX_ADDRESSES = 1024
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 515, 554, 631, 1433, 1521, 1883,
                 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9100, 27017]
RISKY_LOCAL = {21: "ftp", 23: "telnet", 445: "smb", 3389: "rdp", 5900: "vnc", 5985: "winrm", 6379: "redis", 27017: "mongodb"}
SERVICE_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos", 110: "pop3", 135: "msrpc",
                 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 515: "lpd", 554: "rtsp", 631: "ipp",
                 1433: "mssql", 1521: "oracle", 1883: "mqtt", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
                 5985: "winrm", 6379: "redis", 8080: "http", 8443: "https", 9100: "jetdirect", 27017: "mongodb"}


class DiscoverError(Exception):
    """A refusal or a failure the user should read; never a traceback."""


# ---------------------------------------------------------------- local, read-only
def _run(cmd: List[str], timeout: int = 6) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout or ""
    except Exception:
        return ""


def parse_interfaces(text: str) -> List[dict]:
    """ifconfig (macOS/BSD) or `ip -4 -o addr` (Linux) output -> [{"name","ip","prefix"}]."""
    out, name = [], ""
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.:-]+):\s+flags=", line)            # ifconfig header
        if m:
            name = m.group(1)
        m = re.search(r"\binet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", line)
        if m:
            out.append({"name": name, "ip": m.group(1), "prefix": bin(int(m.group(2), 16)).count("1")})
            continue
        m = re.match(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)  # ip -o
        if m:
            out.append({"name": m.group(1), "ip": m.group(2), "prefix": int(m.group(3))})
    return [i for i in out if not i["ip"].startswith("127.")]


def parse_listening(text: str) -> List[dict]:
    """lsof -nP -iTCP -sTCP:LISTEN  or  ss -ltnpH output -> [{"port","address","process","exposed"}]."""
    rows, seen = [], set()
    for line in text.splitlines():
        port = addr = proc = None
        m = re.search(r"\s(\S+):(\d+)\s+\(LISTEN\)", line)                  # lsof
        if m:
            addr, port, proc = m.group(1), int(m.group(2)), line.split()[0]
        else:
            m = re.match(r"^LISTEN\s+\d+\s+\d+\s+(\S+):(\d+)\s+\S+(?:\s+users:\(\(\"([^\"]+)\")?", line)   # ss
            if m:
                addr, port, proc = m.group(1), int(m.group(2)), m.group(3) or ""
        if port is None or (addr, port) in seen:
            continue
        seen.add((addr, port))
        loop = addr in ("127.0.0.1", "[::1]", "::1", "localhost")
        rows.append({"port": port, "address": addr, "process": proc or "", "exposed": not loop})
    return sorted(rows, key=lambda r: (not r["exposed"], r["port"]))


def _memory_bytes() -> int:
    if platform.system() == "Darwin":
        try:
            return int(_run(["sysctl", "-n", "hw.memsize"]).strip() or 0)
        except ValueError:
            return 0
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def _primary_ip() -> str:
    """The address this computer uses to reach the network (a UDP 'connect' sends no packet)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


def local_inventory() -> dict:
    ifaces = parse_interfaces(_run(["ifconfig"]) if platform.system() == "Darwin" else (_run(["ip", "-4", "-o", "addr"]) or _run(["ifconfig"])))
    listening = parse_listening(_run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]) if platform.system() == "Darwin" else (_run(["ss", "-ltnpH"]) or _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])))
    try:
        du = shutil.disk_usage("/")
        disk = {"total_gb": round(du.total / 1e9), "free_gb": round(du.free / 1e9)}
    except OSError:
        disk = {}
    mem = _memory_bytes()
    return {"hostname": socket.gethostname().split(".")[0], "os": platform.platform(), "machine": platform.machine(),
            "cpu_count": os.cpu_count(), "memory_gb": round(mem / 2 ** 30, 1) if mem else None, "disk": disk,
            "primary_ip": _primary_ip(), "interfaces": ifaces, "listening": listening}


def local_exposure(inv: dict) -> List[str]:
    """Plain-language notes about what this computer offers to the network."""
    notes = []
    for r in inv.get("listening", []):
        if r["exposed"] and r["port"] in RISKY_LOCAL:
            notes.append("%s (port %d) is open to the network on this computer. If you do not need it, turn it off; if you do, it is "
                         "a good place for a decoy beside it." % (RISKY_LOCAL[r["port"]].upper(), r["port"]))
    n = sum(1 for r in inv.get("listening", []) if r["exposed"])
    if n and not notes:
        notes.append("%d service(s) listen on the network on this computer; none are in the high-risk list." % n)
    return notes


# ---------------------------------------------------------------- guarded network probe
def check_target(cidr: str, confirmed: bool, primary_ip: str = "") -> ipaddress.IPv4Network:
    """Refuse anything that is not clearly a small private network the user said they own."""
    if cidr.strip().lower() == "auto":
        if not primary_ip:
            raise DiscoverError("Could not work out this computer's network address. Give the range yourself, e.g. --network 192.168.1.0/24")
        cidr = "%s/24" % primary_ip
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise DiscoverError("%r is not a network range. Example: 192.168.1.0/24" % cidr)
    if net.version != 4:
        raise DiscoverError("Only IPv4 ranges are supported.")
    if not (net.is_private or net.is_loopback) or net.is_multicast or net.is_unspecified:
        raise DiscoverError("Refusing %s: it is not a private address range. Anipot only probes your own private networks "
                            "(10.x, 172.16-31.x, 192.168.x)." % net)
    if net.num_addresses > MAX_ADDRESSES:
        raise DiscoverError("Refusing %s: %d addresses is more than the limit of %d. Use a smaller range (a /24 is 256)." %
                            (net, net.num_addresses, MAX_ADDRESSES))
    if not confirmed:
        raise DiscoverError("Not scanning. Probing other machines needs your confirmation that you own or are authorized to test %s.\n"
                            "Re-run with --i-own-this-network if that is true." % net)
    return net


def _probe(ip: str, ports: List[int], timeout: float) -> List[int]:
    open_ports = []
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                open_ports.append(p)
        except OSError:
            pass
    return open_ports


def _rdns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except OSError:
        return ""


def scan_network(net: ipaddress.IPv4Network, ports: Optional[List[int]] = None, timeout: float = 0.5, workers: int = 96) -> List[dict]:
    """Plain TCP connects to a short port list. A host counts as found if any port answers."""
    ports = ports or DEFAULT_PORTS
    addrs = [str(a) for a in (net.hosts() if net.num_addresses > 2 else net)]
    found: List[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(_probe, a, ports, timeout): a for a in addrs}
        for f in concurrent.futures.as_completed(futs):
            op = f.result()
            if op:
                found.append({"ip": futs[f], "ports": sorted(op)})
        found.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))
        names = {h["ip"]: ex.submit(_rdns, h["ip"]) for h in found}
    for h in found:
        try:
            h["hostname"] = names[h["ip"]].result(timeout=3)
        except Exception:
            h["hostname"] = ""
    return found


def parse_arp(text: str, net: ipaddress.IPv4Network) -> List[str]:
    """`arp -an` output -> addresses in `net` this computer has recently talked to (reading a cache; sends nothing)."""
    ips = []
    for line in text.splitlines():
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\) at (?!\(incomplete\))([0-9a-fA-F:]+)", line)
        if m and ipaddress.ip_address(m.group(1)) in net and not m.group(2).lower().startswith(("ff:ff", "1:0:5e")):
            ips.append(m.group(1))
    return sorted(set(ips), key=lambda x: tuple(int(i) for i in x.split(".")))


def infer_role(ports: List[int]) -> str:
    p = set(ports)
    if {88, 389} <= p:
        return "domain controller"
    if p & {1433, 1521, 3306, 5432, 6379, 27017}:
        return "database"
    if p & {9100, 515, 631}:
        return "printer"
    if 554 in p:
        return "camera"
    if 1883 in p:
        return "iot device"
    if p & {80, 443, 8080, 8443} and 22 in p:
        return "web server"
    if p & {445, 139, 135, 3389}:
        return "windows host"
    if p & {80, 443, 8080, 8443}:
        return "web device"
    if 22 in p:
        return "ssh host"
    return "device (no open ports found)" if not p else "device"


def _services(ports: List[int]) -> str:
    return ";".join("%d/%s" % (p, SERVICE_NAMES.get(p, "tcp")) for p in ports)


def build_inventory(hosts: List[dict], local: dict, entries: Optional[List[str]] = None) -> List[dict]:
    """Rows for inventory.csv. This computer is the assumed attacker foothold ("assume breach") unless --entry hosts are named."""
    rows, me = [], local.get("primary_ip", "")
    by_ip = {h["ip"]: dict(h) for h in hosts}
    mine = sorted({r["port"] for r in local.get("listening", []) if r["exposed"]})
    if me:
        by_ip.setdefault(me, {"ip": me, "ports": [], "hostname": local.get("hostname", "")})
        by_ip[me]["ports"] = sorted(set(by_ip[me]["ports"]) | set(mine))
        by_ip[me]["hostname"] = local.get("hostname") or by_ip[me].get("hostname", "")
        by_ip[me]["self"] = True
    for ip in sorted(by_ip, key=lambda x: tuple(int(i) for i in x.split("."))):
        h = by_ip[ip]
        tags = []
        if entries:
            if ip in entries:
                tags.append("dmz")
        elif h.get("self"):
            tags.append("foothold")                         # nothing says what faces the internet, so assume a breach starts here
        net = ipaddress.ip_network("%s/24" % ip, strict=False)
        rows.append({"hostname": (h.get("hostname") or "host-" + ip.replace(".", "-")), "ip": ip,
                     "os": local["os"] if h.get("self") else "", "role": "this computer" if h.get("self") else infer_role(h["ports"]),
                     "services": _services(h["ports"]), "subnet": str(net), "tags": ";".join(tags)})
    return rows


def write_inventory(rows: List[dict], path: str) -> None:
    import csv
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["hostname", "ip", "os", "role", "services", "subnet", "tags"])
        w.writeheader()
        w.writerows(rows)


def write_hardware(local: dict, path: str) -> None:
    with open(path, "w") as fh:
        json.dump(local, fh, indent=1)


def tripwire_specs(rows: List[dict]) -> list:
    """Generic early-warning decoys for a flat LAN where no attack path to a valuable host was found.
    A fake file server and a fake SSH box that nobody has a reason to use: any touch means scanning or a foothold."""
    from .models import DecoySpec
    me = next((r for r in rows if "foothold" in r["tags"] or r["role"] == "this computer"), rows[0] if rows else None)
    if not me:
        return []
    near = "host." + re.sub(r"[^A-Za-z0-9_.-]", "-", me["hostname"].strip())
    why = ("No attack path to a valuable host was found, but a flat network is still where scanning and lateral movement show up first. "
           "This %s has no legitimate users, so any touch is a high-signal alert.")
    return [DecoySpec(kind="host_honeypot", name="lan-fs90", near_asset=near, path_index=0, rationale=why % "fake file server",
                      params={"services": ["smb", "ftp"], "subnet": me["subnet"]}),
            DecoySpec(kind="host_honeypot", name="lan-ssh91", near_asset=near, path_index=0, rationale=why % "fake SSH server",
                      params={"services": ["ssh"], "subnet": me["subnet"]})]
