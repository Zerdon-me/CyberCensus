# -*- coding: utf-8 -*-
"""内网 E2E v2：日志落盘（PowerShell 管道缓冲是超时假象根因）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.argv = ["cybercensus.py"]

OUT = open("packaging/_intranet_test_log.txt", "w", encoding="utf-8")
import cybercensus as cc  # noqa: E402
from datetime import date, timedelta  # noqa: E402

cc.LOG_HOOK = lambda m, lv="*": OUT.write("%s\n" % m)
cc.PROGRESS_HOOK = lambda p, t="": None


def fake_scan(nets, ports=None, threads=64, use_ping=True,
              progress=None, should_stop=None, skip_nets=(), skip_ips=(),
              eng_ref=()):
    return {
        "10.99.0.10": {"ports": [80, 88, 445, 3389], "alive": "tcp",
                       "banners": {}, "net": "10.99.0.0/24"},
        "10.99.0.20": {"ports": [22, 3306], "alive": "tcp",
                       "banners": {3306: "MySQL 5.7.30"},
                       "net": "10.99.0.0/24"},
        "10.99.0.30": {"ports": [], "alive": "icmp", "banners": {},
                       "net": "10.99.0.0/24"},
        "10.99.0.50": {"ports": [], "alive": "arp", "banners": {},
                       "net": "10.99.0.0/24", "mac": "aa:bb:cc:dd:ee:ff"},
    }


cc.scan_intranet_alive = fake_scan
cc.netbios_name = lambda ip: "WIN-OA01" if ip == "10.99.0.10" else ""
cc.ptr_lookup = lambda ip: "oa.corp.local" if ip == "10.99.0.10" else ""
cc.intranet_dns_enum = lambda sufs, threads=16: [("oa.corp.local", "10.99.0.10")]
cc.http_probe = lambda ip, port, scheme, timeout=8: (
    {"title": "OA办公系统", "server": "nginx/1.20"} if ip == "10.99.0.10" else {})
cc.mdns_listen = lambda seconds=3.5: [("10.99.0.40", "printer.corp.local")]
cc.read_arp_cache = lambda: {"10.99.0.50": "aa:bb:cc:dd:ee:ff"}
cc.ping_alive = lambda ip, timeout=1: False

args = cc.build_args("passive", [], out="_t_intranet_out")
args.intranet = True
args.intranet_auto = False
args.intranet_ports = None
args.intranet_skip = "10.99.0.99"
args.intranet_sensitive = False      # 测试环境禁真实敏感探测
args.intranet_dirs = False
eng, files, jp, mp = cc.run_intranet_pipeline(
    args, domains=("corp.local",), ips=["10.99.0.0/24"],
    nets=["10.99.0.0/24"], should_stop=lambda: False)

hosts = {a.host for a in eng.assets.values()}
OUT.write("HOSTS: %s\n" % sorted(hosts))
assert "10.99.0.10" in hosts and "10.99.0.20" in hosts and "10.99.0.30" in hosts
assert "10.99.0.40" in hosts, "mDNS 主机缺失"
assert "10.99.0.50" in hosts, "ARP 补发现主机缺失"
assert "oa.corp.local" in hosts
a10 = [a for a in eng.assets.values()
       if a.host == "10.99.0.10" and a.scheme == "host"][0]
assert a10.confidence == "确认"
assert any("NetBIOS名:WIN-OA01" in e for e in a10.evidence)
dc = [a for a in eng.assets.values() if a.host == "10.99.0.10" and a.port == 88]
assert dc and dc[0].tech == "Kerberos"
assert any("来自网段 10.99.0.0/24" in e
           for a in eng.assets.values() if a.scheme == "host"
           for e in a.evidence), "网段来源缺失"
assert mp and os.path.exists(mp)
OUT.write("ALL INTRANET E2E PASS\n")
OUT.close()
print("ALL INTRANET E2E PASS")
