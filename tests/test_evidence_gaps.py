# -*- coding: utf-8 -*-
"""task#23 端到端验证：仿冒嫌疑降级 + RDAP 冲突降级（离线构造，不跑网络阶段）。"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cybercensus as cc
from datetime import date, timedelta

cc.LOG_HOOK = lambda m, lv="*": None
cc.PROGRESS_HOOK = lambda p, t="": None

def make_engine():
    args = cc.build_args("passive", [], out="_t_evid_out")   # passive 不触发网络探测
    eng = cc.Engine(args)
    eng.names = ["示例公司"]
    return eng

eng = make_engine()

# 用例1：全套真证据 + 新注册域名（30 天）→ 确认压疑似
eng.anchor["domain_created"]["example.com"] = (
    date.today() - timedelta(days=30)).isoformat()
a = eng.add_asset("example.com", None, None, source="test")
a.beian = "川ICP备12345678号"
eng.anchor["beian"].add(a.beian)
a.title = "示例公司官网"
eng.anchor["orgs"].add("示例公司")
eng.evaluate()
print("U1 仿冒嫌疑 →", a.confidence, "|", a.reject_reason)
assert a.confidence == "疑似", a.confidence
assert "仿冒" in (a.reject_reason or "") or "域名" in (a.reject_reason or "")
assert any(x.startswith("W|") for x in a.evidence), a.evidence

# 用例2：全套真证据 + 老域名（3 年）→ 保持确认
eng.anchor["domain_created"]["example.com"] = (
    date.today() - timedelta(days=365 * 3)).isoformat()
eng.evaluate()
print("U2 老域名   →", a.confidence, "|", a.reject_reason)
assert a.confidence == "确认", a.confidence
assert not any(x.startswith("W|") for x in a.evidence)

# 用例3：RDAP 注册人与锚点组织名不一致 → 确认压疑似 + X 标记
b = eng.add_asset("intl-skip.com", None, None, source="test")
b.beian = "川ICP备12345678号"
b.rdap_org = "Totally Different Hosting Ltd"
eng.evaluate()
print("U3 RDAP冲突 →", b.confidence, "|", b.reject_reason)
assert b.confidence == "疑似", b.confidence
assert any(x.startswith("X|") for x in b.evidence), b.evidence

# 用例4：RDAP 注册人隐私保护占位 → 不触发冲突
c_ = eng.add_asset("intl-skip2.com", None, None, source="test")
c_.beian = "川ICP备12345678号"
c_.rdap_org = "REDACTED FOR PRIVACY"
eng.evaluate()
print("U4 隐私占位 →", c_.confidence)
assert c_.confidence == "确认", c_.confidence

# 用例5：favicon 唯一命中 → C（模板嫌疑）；有其他佐证 → B
d = eng.add_asset("template-site.com", None, None, source="test")
d.favicon = "same-hash-as-anchor"
eng.anchor["favicon"].add("same-hash-as-anchor")
eng.evaluate()
print("U5 favicon唯一 →", d.confidence)
assert any(x.startswith("C|favicon相同(模板嫌疑") for x in d.evidence), d.evidence
assert not any(x.startswith("B|favicon一致") for x in d.evidence)

d2 = eng.add_asset("with-beian-template.com", None, None, source="test")
d2.beian = "川ICP备12345678号"
d2.favicon = "same-hash-as-anchor"
eng.evaluate()
print("U6 favicon+备案 →", d2.confidence)
assert any(x.startswith("B|favicon一致") for x in d2.evidence), d2.evidence

# 用例7：非公信 CA 证书 O= 互证降 B
e_ = eng.add_asset("selfsigned-site.com", None, None, source="test")
e_.cert_org = "示例公司"
e_.cert_issuer = "Self-Signed Custom CA"
eng.evaluate()
print("U7 自签CA证书 →", e_.confidence)
assert any(x.startswith("B|证书O=一致(非公信CA,降权)") for x in e_.evidence), e_.evidence
assert not any(x.startswith("A|证书O=一致") for x in e_.evidence)

# 用例8：公信 CA 证书 O= 互证保持 A
f_ = eng.add_asset("publicca-site.com", None, None, source="test")
f_.cert_org = "示例公司"
f_.cert_issuer = "DigiCert Global G2 TLS RSA2048 SHA256"
eng.evaluate()
print("U8 公信CA证书 →", f_.confidence)
assert any(x.startswith("A|证书O=一致") for x in f_.evidence), f_.evidence

# 用例9：IPv6 同地址 → B
g_ = eng.add_asset("v6-site.com", None, None, source="test")
eng.anchor["ipv6"].add("2001:db8:1a2b::1234")
g_.ipv6.add("2001:db8:1a2b::1234")
eng.evaluate()
print("U9 IPv6同址 →", g_.confidence)
assert any(x.startswith("B|IPv6地址与锚点一致") for x in g_.evidence), g_.evidence

# 用例10：IPv6 同 /64 前缀 → C
h_ = eng.add_asset("v6-site2.com", None, None, source="test")
h_.ipv6.add("2001:db8:1a2b::abcd")
eng.evaluate()
print("U10 IPv6同前缀 →", h_.confidence)
assert any(x.startswith("C|IPv6前缀与锚点同源") for x in h_.evidence), h_.evidence

# 用例11：证据时间戳写入
assert getattr(a, "evidence_at", ""), "evidence_at 未写入"
print("U11 evidence_at =", a.evidence_at)

# 用例12：_ip6_prefix64 归一化
assert cc._ip6_prefix64("2001:0db8:1a2b:000f::1") == cc._ip6_prefix64("2001:db8:1a2b:f::9")
print("U12 prefix64 OK")

print("ALL E2E PASS")
