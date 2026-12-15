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

print("ALL E2E PASS")
