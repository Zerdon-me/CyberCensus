# -*- coding: utf-8 -*-
"""从 GitHub Release 拉取 v0.24.3 Linux 包与校验和到本地 dist（与官方逐字节一致）。"""
import json
import os
import sys
import urllib.request

TAG = sys.argv[1] if len(sys.argv) > 1 else "v0.24.3"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")

req = urllib.request.Request(
    "https://api.github.com/repos/Zerdon-me/CyberCensus/releases/tags/" + TAG,
    headers={"User-Agent": "cc"})
rel = json.loads(urllib.request.urlopen(req, timeout=30).read().decode())
assets = {a["name"]: (a["browser_download_url"], a["size"]) for a in rel["assets"]}

for name in ("CyberCensus-linux-x86_64.tar.gz", "SHA256SUMS-linux.txt"):
    url, size = assets[name]
    dest = os.path.join(DIST, name)
    print("downloading", name, (size // 1048576 if size > 1048576 else size), "...")
    for attempt in range(4):
        try:
            req2 = urllib.request.Request(url, headers={"User-Agent": "cc"})
            with urllib.request.urlopen(req2, timeout=3600) as r, \
                    open(dest + ".part", "wb") as f:
                while True:
                    chunk = r.read(1 << 22)
                    if not chunk:
                        break
                    f.write(chunk)
            os.replace(dest + ".part", dest)
            got = os.path.getsize(dest)
            print("  ok", got, "size match:", got == size)
            break
        except Exception as e:
            print("  retry", attempt + 1, str(e)[:80])
    else:
        raise SystemExit("下载失败: " + name)
print("LINUX PKG DONE")
