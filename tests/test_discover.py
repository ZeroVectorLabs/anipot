import csv, json, os, socket, threading
import pytest
from anipot import cli, discover as d
from anipot.onprem import parse_network

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255
"""
IPO = "2: eth0    inet 10.0.0.5/22 brd 10.0.3.255 scope global eth0\n1: lo    inet 127.0.0.1/8 scope host lo\n"
LSOF = """COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
rapportd  512 me    8u  IPv4 0x1      0t0  TCP *:49152 (LISTEN)
cupsd     600 root  6u  IPv4 0x2      0t0  TCP 127.0.0.1:631 (LISTEN)
sshd      700 root  3u  IPv4 0x3      0t0  TCP *:22 (LISTEN)
sshd      700 root  4u  IPv6 0x4      0t0  TCP *:22 (LISTEN)
"""
SS = 'LISTEN 0 128 0.0.0.0:3389 0.0.0.0:* users:(("xrdp",pid=1,fd=3))\nLISTEN 0 5 127.0.0.1:631 0.0.0.0:*\n'


def test_parse_interfaces_both_formats_and_skips_loopback():
    assert d.parse_interfaces(IFCONFIG) == [{"name": "en0", "ip": "192.168.1.23", "prefix": 24}]
    assert d.parse_interfaces(IPO) == [{"name": "eth0", "ip": "10.0.0.5", "prefix": 22}]


def test_parse_listening_marks_what_is_exposed():
    rows = {r["port"]: r for r in d.parse_listening(LSOF)}
    assert rows[22]["exposed"] and rows[22]["process"] == "sshd" and not rows[631]["exposed"] and len(rows) == 3
    ss = {r["port"]: r for r in d.parse_listening(SS)}
    assert ss[3389]["exposed"] and ss[3389]["process"] == "xrdp" and not ss[631]["exposed"]


def test_local_exposure_flags_risky_services():
    notes = d.local_exposure({"listening": d.parse_listening(SS)})
    assert any("RDP" in n for n in notes)


def test_the_probe_refuses_unless_it_is_small_private_and_confirmed():
    with pytest.raises(d.DiscoverError, match="not a private"):
        d.check_target("8.8.8.0/24", True)
    with pytest.raises(d.DiscoverError, match="not a private"):
        d.check_target("93.184.216.34/32", True)
    with pytest.raises(d.DiscoverError, match="limit"):
        d.check_target("10.0.0.0/8", True)
    with pytest.raises(d.DiscoverError, match="--i-own-this-network"):
        d.check_target("192.168.1.0/24", False)
    with pytest.raises(d.DiscoverError, match="not a network range"):
        d.check_target("hello", True)
    assert str(d.check_target("192.168.1.0/24", True)) == "192.168.1.0/24"
    assert str(d.check_target("auto", True, "10.1.2.3")) == "10.1.2.0/24"
    with pytest.raises(d.DiscoverError):
        d.check_target("auto", True, "")


def _listener():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(5)
    def serve():
        try:
            for _ in range(3):
                s.accept()
        except OSError:
            pass                                                       # listener closed by the test
    threading.Thread(target=serve, daemon=True).start()
    return s


def test_scan_finds_an_open_port_on_loopback_and_only_that():
    s = _listener()
    port = s.getsockname()[1]
    import ipaddress
    found = d.scan_network(ipaddress.ip_network("127.0.0.1/32"), [port, port + 1 if port < 65535 else port - 1], timeout=0.3)
    s.close()
    assert found and found[0]["ip"] == "127.0.0.1" and found[0]["ports"] == [port]


def test_role_inference_from_ports():
    assert d.infer_role([88, 389, 445]) == "domain controller" and d.infer_role([5432]) == "database"
    assert d.infer_role([9100]) == "printer" and d.infer_role([22, 80]) == "web server" and d.infer_role([445]) == "windows host"


def _local():
    return {"hostname": "mac", "os": "macOS", "primary_ip": "192.168.1.23", "listening": d.parse_listening(LSOF)}


def test_inventory_csv_is_read_by_the_existing_parser_and_marks_the_foothold(tmp_path):
    hosts = [{"ip": "192.168.1.1", "ports": [80, 443], "hostname": "router"}, {"ip": "192.168.1.40", "ports": [445, 3389], "hostname": ""},
             {"ip": "192.168.1.50", "ports": [88, 389, 445], "hostname": "dc1"}]
    rows = d.build_inventory(hosts, _local())
    d.write_inventory(rows, str(tmp_path / "inventory.csv"))
    g = parse_network(str(tmp_path))
    me = [a for a in g.assets.values() if a.attrs.get("hostname") == "mac"][0]
    assert "foothold" in me.tags and me.attrs["_internet_ports"]
    assert any(e.src == "internet" and e.dst == me.id and "foothold" in e.note for e in g.edges)
    assert g.assets["host.dc1"].attrs.get("_admin")                      # domain controller recognised from its ports
    named = [r for r in rows if r["ip"] == "192.168.1.40"][0]
    assert named["hostname"] == "host-192-168-1-40" and named["role"] == "windows host"


def test_entry_hosts_replace_the_foothold_assumption():
    rows = d.build_inventory([{"ip": "192.168.1.1", "ports": [80], "hostname": "router"}], _local(), ["192.168.1.1"])
    tags = {r["hostname"]: r["tags"] for r in rows}
    assert tags["router"] == "dmz" and tags["mac"] == ""


def test_cli_refuses_without_confirmation_and_never_probes(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(d, "scan_network", lambda *a, **k: pytest.fail("must not probe"))
    monkeypatch.setattr(d, "local_inventory", _local_full)
    assert cli.main(["discover", "--network", "192.168.1.0/24", "--out", str(tmp_path)]) == 2
    assert "--i-own-this-network" in capsys.readouterr().out
    assert cli.main(["discover", "--network", "8.8.8.0/24", "--i-own-this-network", "--out", str(tmp_path)]) == 2
    assert "not a private" in capsys.readouterr().out


def _local_full():
    l = _local()
    l.update({"cpu_count": 8, "memory_gb": 16.0, "disk": {}, "interfaces": [], "machine": "arm64"})
    return l


def test_cli_discover_end_to_end_recommends_decoys(tmp_path, monkeypatch, capsys):
    fake = [{"ip": "192.168.1.1", "ports": [80, 443], "hostname": "router"}, {"ip": "192.168.1.30", "ports": [445, 3389], "hostname": "pc2"},
            {"ip": "192.168.1.50", "ports": [88, 389, 445, 3389], "hostname": "dc1"}, {"ip": "192.168.1.60", "ports": [22, 5432], "hostname": "db1"}]
    monkeypatch.setattr(d, "local_inventory", _local_full)
    monkeypatch.setattr(d, "scan_network", lambda *a, **k: fake)
    monkeypatch.setattr(d, "arp_table", lambda: "")                      # do not read this machine's real ARP cache in tests
    assert cli.main(["discover", "--network", "192.168.1.0/24", "--i-own-this-network", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "WHERE TO PUT HONEYPOTS" in out and "nothing is deployed" in out
    assert os.path.exists(tmp_path / "hardware.json") and os.path.exists(tmp_path / "dashboard.html")
    assert json.load(open(tmp_path / "hardware.json", encoding="utf-8"))["hostname"] == "mac"
    rows = list(csv.DictReader(open(tmp_path / "inventory.csv", encoding="utf-8")))
    assert len(rows) == 5


def test_cli_discover_without_network_only_inventories_this_computer(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(d, "local_inventory", _local_full)
    assert cli.main(["discover", "--out", str(tmp_path)]) == 0
    assert "--network auto --i-own-this-network" in capsys.readouterr().out


def test_parse_arp_keeps_only_real_neighbours_in_the_range():
    import ipaddress
    text = ("? (192.168.1.254) at aa:bb:cc:dd:ee:01 on en0 ifscope [ethernet]\n? (192.168.1.30) at (incomplete) on en0\n"
            "? (192.168.1.77) at 12:34:56:78:9a:bc on en0\n? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0\n? (10.0.0.9) at aa:aa:aa:aa:aa:aa on en1\n")
    assert d.parse_arp(text, ipaddress.ip_network("192.168.1.0/24")) == ["192.168.1.77", "192.168.1.254"]


def test_a_flat_lan_with_nothing_valuable_still_gets_validated_tripwire_decoys(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(d, "local_inventory", _local_full)
    monkeypatch.setattr(d, "scan_network", lambda *a, **k: [{"ip": "192.168.1.254", "ports": [80, 443], "hostname": "router"}])
    monkeypatch.setattr(d, "arp_table", lambda: "")
    assert cli.main(["discover", "--network", "192.168.1.0/24", "--i-own-this-network", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "generic early-warning tripwires" in out and "lan-fs90" in out and "isolated device" in out
    from anipot.onprem_decoys import validate_onprem
    text = open(tmp_path / "decoys_onprem.json", encoding="utf-8").read()
    assert validate_onprem(text)[0] and "lan-ssh91" in text


WIN_NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1012
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       3300
  TCP    [::]:3389              [::]:0                 LISTENING       980
  TCP    192.168.1.5:50000      52.1.1.1:443           ESTABLISHED     777
"""
WIN_TASKS = '"svchost.exe","1012","Services","0","9,000 K"\n"System","4","Services","0","144 K"\n"postgres.exe","3300","Services","0","30,000 K"\n'
WIN_ARP = """
Interface: 192.168.1.5 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.40          11-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
WIN_PS = json.dumps([{"InterfaceAlias": "Ethernet", "IPAddress": "192.168.1.5", "PrefixLength": 24},
                     {"InterfaceAlias": "Loopback", "IPAddress": "127.0.0.1", "PrefixLength": 8},
                     {"InterfaceAlias": "Wi-Fi", "IPAddress": "169.254.3.4", "PrefixLength": 16}])


def test_windows_netstat_tasklist_and_exposure():
    rows = {r["port"]: r for r in d.parse_netstat_windows(WIN_NETSTAT, d.parse_tasklist(WIN_TASKS))}
    assert set(rows) == {135, 445, 5432, 3389}                       # the ESTABLISHED line is not a listener
    assert rows[445]["exposed"] and rows[445]["process"] == "System" and not rows[5432]["exposed"] and rows[3389]["exposed"]
    assert any("SMB" in n for n in d.local_exposure({"listening": list(rows.values())}))


def test_windows_arp_and_powershell_interfaces():
    import ipaddress
    assert d.parse_arp(WIN_ARP, ipaddress.ip_network("192.168.1.0/24")) == ["192.168.1.1", "192.168.1.40"]
    assert d.parse_ps_interfaces(WIN_PS) == [{"name": "Ethernet", "ip": "192.168.1.5", "prefix": 24}]
    assert d.parse_ps_interfaces(json.dumps({"InterfaceAlias": "E", "IPAddress": "10.0.0.2", "PrefixLength": 8}))[0]["ip"] == "10.0.0.2"   # one NIC: PowerShell emits an object, not a list
    assert d.parse_ps_interfaces("not json") == []


def test_local_inventory_dispatches_per_operating_system(monkeypatch):
    calls = []
    monkeypatch.setattr(d.platform, "system", lambda: "Windows")
    monkeypatch.setattr(d, "_run", lambda cmd, timeout=6: calls.append(cmd[0]) or "")
    monkeypatch.setattr(d, "_windows_memory", lambda: 16 * 2 ** 30)
    inv = d.local_inventory()
    assert inv["memory_gb"] == 16.0 and "netstat" in calls and "powershell" in calls and "lsof" not in calls and "ss" not in calls
    calls.clear()
    monkeypatch.setattr(d.platform, "system", lambda: "Linux")
    d.local_inventory()
    assert "ss" in calls and "netstat" not in calls and "powershell" not in calls


def test_generated_files_are_valid_utf8(tmp_path):
    out = str(tmp_path)
    assert cli.main(["demo", "--out", out]) == 0
    for f in ("dashboard.html", "investigation.html", "assets.html", "replay.html"):
        open(os.path.join(out, f), "rb").read().decode("utf-8")


def test_a_legacy_windows_console_shows_question_marks_instead_of_crashing(monkeypatch):
    import io, sys
    raw = io.BytesIO()
    console = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")        # cannot represent Hebrew
    monkeypatch.setattr(sys, "stdout", console)
    assert cli.main([]) == 0                                                      # prints the English + Hebrew guide
    console.flush()
    assert b"anipot demo" in raw.getvalue() and b"?" in raw.getvalue()
