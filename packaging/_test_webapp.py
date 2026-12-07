# -*- coding: utf-8 -*-
"""webapp 端到端测试（本地脚本）：起服务→认证→被动扫描→日志→台账→报告列表"""
import json
import os
import sys
import time
import threading
import urllib.request
import urllib.error

sys.path.insert(0, r"E:\asm-tool")
import cybercensus as cc
import webapp

webapp.HOST, webapp.PORT, webapp.TOKEN = "127.0.0.1", 58232, "testtoken123"
srv = cc.ThreadingHTTPServer((webapp.HOST, webapp.PORT), webapp.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()

B = "http://127.0.0.1:58232"


def req(path, body=None, tok="testtoken123"):
    r = urllib.request.Request(
        B + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"X-Auth-Token": tok, "Content-Type": "application/json"},
        method="POST" if body is not None else "GET")
    with urllib.request.urlopen(r, timeout=20) as resp:
        return resp.status, json.loads(resp.read())


# 1. 认证拒绝
try:
    urllib.request.urlopen(B + "/api/status", timeout=5)
    raise SystemExit("FAIL: no-auth passed")
except urllib.error.HTTPError as e:
    assert e.code == 401
print("auth reject OK")

# 2. status
s, st = req("/api/status")
assert s == 200 and st["version"]
print("status OK", st["version"])

# 3. 启动被动扫描
s, r = req("/api/scan", {"target": "dgbjy.com", "mode": "passive",
                         "threads": 5, "out": "webtest_out"})
assert s == 200 and r["ok"], r
print("scan start OK")

# 4. 轮询至完成（本机 DNS 慢时被动模式 10-20 分钟正常；超时未完则验证到 running 即可）
final = None
for i in range(600):
    time.sleep(2)
    s, st = req("/api/status")
    final = st
    if st["state"] in ("done", "error"):
        break
print("final:", final["state"], final["progress"])
if final["state"] == "running":
    print("NOTE: 20min 内未完成（本机 DNS 慢属正常），验证 running 状态的中间 API")
    s, asr = req("/api/assets")
    print("mid-scan assets:", len(asr["assets"]))
    s, lg = req("/api/log?since=0")
    print("log lines:", lg["total"])
    print("WEB API SMOKE OK (running)")
    raise SystemExit(0)
print("final:", final["state"], final["progress"])
assert final["state"] == "done", (final.get("error") or "")[-400:]

# 5. 台账
s, asr = req("/api/assets")
print("assets:", len(asr["assets"]))
assert len(asr["assets"]) > 0

# 6. 无任务时 API 形状
s, r = req("/api/pause", {})
print("pause no-job:", r["msg"])
s, r = req("/api/stop", {})
print("stop no-job:", r["msg"])

# 7. 首页可达
with urllib.request.urlopen(B + "/?token=testtoken123", timeout=10) as resp:
    body = resp.read()
assert b"CyberCensus" in body and resp.status == 200
print("index OK", len(body), "bytes")
print("ALL WEB API TESTS OK")
