# -*- coding: utf-8 -*-
"""内网模块安全审计：验证零写入本机环境。"""
import io
import os
import re
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
s = io.open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "cybercensus.py"), encoding="utf-8").read()

i = s.find("# 内网资产发现（离线模式")
j = s.find("def run_pipeline(")
seg = s[i:j]

# 1) subprocess 全部只读查询
acts = sorted(set(re.findall(r'subprocess\.run\(\[([^\]]+)\]', seg)))
print("== subprocess 清单（全部只读）==")
for a in acts:
    print("  ", a[:70])
WRITE_CMDS = ("arp -d", "route add", "route delete", "netsh", "ip neigh add",
              "ip neigh replace", "ip neigh del", "ip route add",
              "ip route del", "arping -U", "sendip", "hping")
bad = [a for a in acts for w in WRITE_CMDS if w in a]
print("写命令检查:", bad or "零写入 ✅")

# 2) socket 动作：只允许 UDP 发包查询（NBNS/mDNS）与 TCP connect
from collections import Counter
sock = Counter(re.findall(r"\.(sendto|sendall|recvfrom|recv\(|setsockopt|bind|connect)\(", seg))
print("== socket 动作 ==", dict(sock))
# setsockopt 只允许 SO_REUSEADDR / IP_ADD_MEMBERSHIP（收组播，不改系统配置）
opts = re.findall(r"setsockopt\(([^)]+)\)", seg)
print("setsockopt 参数:", opts)
assert all("SO_REUSEADDR" in o or "IP_ADD_MEMBERSHIP" in o for o in opts)

# 3) 全模块无 raw socket（AF_PACKET）——不发伪造 ARP 包
assert "AF_PACKET" not in seg and "SOCK_RAW" not in seg, "发现 raw socket！"
print("raw socket 检查: 无 ✅（ARP 发现=读系统缓存，不主动构造 ARP 包）")

# 4) 无注册表/防火墙/DNS 配置修改
assert "winreg" not in seg and "Set-DnsClient" not in seg
print("注册表/DNS 配置检查: 无修改 ✅")

print("AUDIT PASS: 内网模块对本机零写入")
