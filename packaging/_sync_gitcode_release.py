# -*- coding: utf-8 -*-
"""把 GitHub Release 的附件同步到 GitCode Release（预签名上传）。

运行：py -3.11 packaging/_sync_gitcode_release.py v0.17.7
前置：GitCode 上该 tag 的 release 已创建（_create_gitcode_release 或 API）。
"""
import json
import os
import socket
import sys
import urllib.request

# DNS 兜底：本机解析器偶发对特定域名 getaddrinfo 失败（系统 nslookup 正常），
# 失败时用 HOST_OVERRIDES 环境变量里的 A 记录直接覆盖（host=ip,host=ip）。
_HOST_OVERRIDES = {}
for _pair in os.environ.get("HOST_OVERRIDES", "").split(","):
    if "=" in _pair:
        _h, _ip = _pair.split("=", 1)
        _HOST_OVERRIDES[_h.strip()] = _ip.strip()

if _HOST_OVERRIDES:
    _orig_getaddrinfo = socket.getaddrinfo
else:
    _orig_getaddrinfo = socket.getaddrinfo


def _patched_getaddrinfo(host, *a, **kw):
    if host in _HOST_OVERRIDES:
        host = _HOST_OVERRIDES[host]
    import time
    last = None
    for _ in range(4):                      # 本机 DNS 间歇丢包，重试兜底
        try:
            return _orig_getaddrinfo(host, *a, **kw)
        except socket.gaierror as e:
            last = e
            time.sleep(0.6)
    raise last


socket.getaddrinfo = _patched_getaddrinfo

GITCODE_TOKEN = os.environ.get("GITCODE_TOKEN", "")   # 不硬编码，避免入库泄露
OWNER, REPO = "Zerdon-me", "CyberCensus"
GC_OWNER, GC_REPO = "chao321654987", "CyberCensus"


def gh_assets(tag):
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/%s/releases/tags/%s" % (OWNER, REPO, tag),
        headers={"User-Agent": "cybercensus-sync"})
    with urllib.request.urlopen(req) as r:
        rel = json.load(r)
    return [(a["name"], a["browser_download_url"], a["size"])
            for a in rel["assets"] if a["name"].startswith(("CyberCensus", "SHA256"))]


def upload_gitcode(tag, file_name, local_path):
    url_api = ("https://api.gitcode.com/api/v5/repos/%s/%s/releases/%s/upload_url"
               "?access_token=%s&file_name=%s" % (GC_OWNER, GC_REPO, tag,
                                                  GITCODE_TOKEN, file_name))
    with urllib.request.urlopen(url_api) as r:
        up = json.load(r)
    headers = dict(up.get("headers") or {})
    data = open(local_path, "rb").read()
    req = urllib.request.Request(up["url"], data=data, method="PUT",
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=1800) as r:
        return r.status


def main(tag):
    tmp = r"E:\asm-tool\dist\_sync"
    os.makedirs(tmp, exist_ok=True)
    for name, url, size in gh_assets(tag):
        local = os.path.join(tmp, name)
        if not os.path.exists(local) or os.path.getsize(local) != size:
            print("downloading", name, size // 1024 // 1024, "MB ...")
            req = urllib.request.Request(url, headers={"User-Agent": "cc"})
            with urllib.request.urlopen(req, timeout=3600) as r, open(local, "wb") as f:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
        print("uploading", name, "...")
        upload_gitcode(tag, name, local)
        print("  ok ->", tag, name)
    print("DONE", tag)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "v0.17.7")
