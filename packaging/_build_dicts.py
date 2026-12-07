# -*- coding: utf-8 -*-
"""一次性：从桌面 fuzzDicts 生成内置字典 dicts/（本地脚本，不入库生成源）。

产出：
  dicts/dir_paths.txt  —— 目录/文件路径字典（top7000+fileName10000 裁剪）
  dicts/sub_names.txt  —— 子域名词典（main.txt 短词，DNS 解析自然过滤）
"""
import io
import re
import os

SRC = r"C:\Users\Lenovo\Desktop\zidian\fuzzDicts"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "dicts")
os.makedirs(OUT, exist_ok=True)

# ---- 1. 路径字典 ----
paths, seen = [], set()


def add_path(p):
    p = p.strip()
    if not p or p.startswith(("%", "#", "!", "+", "~")):
        return
    p = "/" + p.lstrip("/")
    if p in seen or len(p) > 60 or "%" in p or " " in p:
        return
    # 只留 ASCII 路径，且去掉 1 字符目录（/0 /e 这类噪音）
    if not re.match(r"^/[\x21-\x7e]+$", p) or len(p) < 3:
        return
    seen.add(p)
    paths.append(p)


with io.open(os.path.join(SRC, "directoryDicts", "top7000.txt"),
             encoding="utf-8", errors="ignore") as f:
    for line in f:
        add_path(line)
with io.open(os.path.join(SRC, "directoryDicts", "fileName10000.txt"),
             encoding="utf-8", errors="ignore") as f:
    for line in f:
        w = line.strip()
        if w and "." in w and not w.startswith(("%", "!", "#")):
            add_path(w)
paths.sort(key=lambda p: (p.count("/"), len(p)))
with io.open(os.path.join(OUT, "dir_paths.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(paths[:1200]))
print("dir_paths.txt:", min(len(paths), 1200))

# ---- 2. 子域名字典 ----
subs, sseen = [], set()
with io.open(os.path.join(SRC, "subdomainDicts", "main.txt"),
             encoding="utf-8", errors="ignore") as f:
    for line in f:
        w = line.strip().lower()
        if not w or w in sseen or "." in w or "*" in w:
            continue
        if not re.match(r"^[a-z][a-z0-9\-]{1,11}$", w):
            continue
        sseen.add(w)
        subs.append(w)
# ≥3 字符全保留（按长度排，DNS 解析自然过滤无效词），2 字符只留常见词
two = ("oa hr it vpn mail ftp erp crm bz bm db dc img cdn app api web www admin "
       "bbs blog news shop pay zwfw gov jw xy yy zy kjj qr yyb sxsw yb yj kfq").split()
out = [w for w in subs if len(w) >= 3] + two
out = sorted(set(out), key=lambda w: (len(w), w))
with io.open(os.path.join(OUT, "sub_names.txt"), "w", encoding="utf-8") as f:
    f.write("\n".join(out[:700]))
print("sub_names.txt:", min(len(out), 700))
