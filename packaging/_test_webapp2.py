# -*- coding: utf-8 -*-
"""webapp 端到端测试 v2：每步包异常打印 HTTPError body，便于定位"""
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

webapp.HOST, webapp.PORT, webapp.TOKEN = "127.0.0.1", 58233, "testtoken123"
srv = cc.ThreadingHTTPServer((webapp.HOST, webapp.PORT), webapp.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()

B = "http://127.0.0.1:58233"


def req(path, body=None, tok="testtoken123"):
    r = urllib.request.Request(
        B + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"X-Auth-Token": tok, "Content-Type": "application/json"},
        method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print("HTTP %d at %s: %s" % (e.code, path, e.read()[:200]))
        raise


try:
    try:
        urllib.request.urlopen(B + "/api/status", timeout=5)
        raise SystemExit("FAIL: no-auth passed")
    except urllib.error.HTTPError as e:
        assert e.code == 401
    print("auth reject OK")

    s, st = req("/api/status")
    print("status OK", st["version"])

    s, r = req("/api/scan", {"target": "dgbjy.com", "mode": "passive",
                             "threads": 5, "out": "webtest_out"})
    print("scan:", r)
    for i in range(600):
        time.sleep(2)
        s, st = req("/api/status")
        if st["state"] in ("done", "error", "running"):
            if st["state"] == "running" and i < 590:
                continue
            break
    print("final:", st["state"], st["progress"])
    if st["state"] == "error":
        print("ERROR TAIL:", (st.get("error") or "")[-500:])
        raise SystemExit(1)

    s, asr = req("/api/assets")
    print("assets:", len(asr["assets"]), asr.get("note", ""))
    s, rep = req("/api/report")
    print("files:", rep["files"])
    s, r = req("/api/pause", {})
    print("pause no-job:", r)
    with urllib.request.urlopen(B + "/?token=testtoken123", timeout=10) as resp:
        b = resp.read()
    print("index OK", len(b))
    print("ALL WEB API TESTS OK")
finally:
    srv.shutdown()
