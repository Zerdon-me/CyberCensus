# -*- coding: utf-8 -*-
"""webapp 端到端测试 v3：结果直写文件，避免管道缓冲吞输出"""
import json
import os
import sys
import time
import threading
import urllib.request
import urllib.error

OUT = r"E:\asm-tool\packaging\_webapp_test_result.txt"
F = open(OUT, "w", encoding="utf-8", buffering=1)


def say(*a):
    print(*a, file=F)


sys.path.insert(0, r"E:\asm-tool")
import cybercensus as cc
import webapp

webapp.HOST, webapp.PORT, webapp.TOKEN = "127.0.0.1", 58234, "testtoken123"
srv = cc.ThreadingHTTPServer((webapp.HOST, webapp.PORT), webapp.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
say("server up on 58234")

B = "http://127.0.0.1:58234"


def req(path, body=None):
    r = urllib.request.Request(
        B + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"X-Auth-Token": "testtoken123", "Content-Type": "application/json"},
        method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read()[:200]
        say("HTTP %d at %s: %s" % (e.code, path, body))
        return e.code, None


try:
    try:
        urllib.request.urlopen(B + "/api/status", timeout=5)
        say("FAIL: no-auth passed")
    except urllib.error.HTTPError as e:
        assert e.code == 401
    say("1 auth reject OK")

    s, st = req("/api/status")
    say("2 status:", s, st.get("version"))

    s, r = req("/api/scan", {"target": "dgbjy.com", "mode": "passive",
                             "threads": 5, "out": "webtest_out"})
    say("3 scan:", s, r)
    if not (s == 200 and r and r.get("ok")):
        raise SystemExit(0)

    st = None
    for i in range(600):
        time.sleep(2)
        s, st = req("/api/status")
        if st and st["state"] in ("done", "error"):
            break
    say("4 final:", st["state"], st["progress"])
    if st["state"] == "error":
        say("ERROR TAIL:", (st.get("error") or "")[-500:])

    s, asr = req("/api/assets")
    say("5 assets:", len(asr.get("assets", [])) if asr else "req-failed",
        (asr or {}).get("note", ""))
    if asr and asr.get("assets"):
        say("   sample:", json.dumps(asr["assets"][:2], ensure_ascii=False)[:200])

    s, rep = req("/api/report")
    say("6 report files:", rep)

    s, r = req("/api/pause", {})
    say("7 pause no-job:", s, r)
    s, r = req("/api/stop", {})
    say("8 stop no-job:", s, r)

    with urllib.request.urlopen(B + "/?token=testtoken123", timeout=10) as resp:
        b = resp.read()
    say("9 index OK", len(b))
    say("ALL DONE")
finally:
    say("END")
    F.close()
    srv.shutdown()
