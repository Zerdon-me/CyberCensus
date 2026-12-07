#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""组装 Linux 免安装包（CLI + 增强引擎 + nuclei 模板）。

用法：
  python3 packaging/pack_linux.py \
      --tools build_tools --templates nuclei-templates

产物：
  dist/CyberCensus-linux-x86_64.tar.gz
  dist/SHA256SUMS-linux.txt

说明：Linux 包只提供命令行（GUI 依赖桌面环境和 python3-tk，源码运行即可）。
"""

import argparse
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile

try:
    sys.stdout.reconfigure(errors="replace")
    sys.stderr.reconfigure(errors="replace")
except Exception:
    pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
NAME = "CyberCensus-linux-x86_64"
TOOL_NAMES = ("subfinder", "httpx", "nuclei")

TOP_FILES = ("cybercensus.py", "providers.py", "tool_updater.py",
             "port_presets.py", "requirements-cli.txt", "README.md", "README.en.md",
             "LICENSE", "NOTICE", "TERMS.md", "TERMS.en.md",
             "COMMERCIAL.md", "SECURITY.md",
             "CHANGELOG.md",
             "webapp.py", "webapp_index.html")

WRAPPER = """#!/usr/bin/env bash
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -x "$here/.venv/bin/python" ]; then
  PY="$here/.venv/bin/python"
else
  PY=python3
fi
exec "$PY" "$here/cybercensus.py" "$@"
"""

INSTALL = """#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
./.venv/bin/pip install -U pip
./.venv/bin/pip install -r requirements-cli.txt
echo
echo "安装完成：./start.sh 直接启动 Web 控制台，或 ./cybercensus 命令行使用"
echo "仅限自有资产或已获书面授权的目标使用。"
"""

# 一键启动（CyberStrikeAI 式体验）：环境检查 → 依赖缺啥装啥 → 启动 Web 控制台。
# 无参数 = 启动 Web；带参数 = 透传给 cybercensus CLI。
START = """#!/usr/bin/env bash
# CyberCensus 一键启动：./start.sh [update | CLI 参数]
#   ./start.sh              → 检查环境 → 启动 Web 控制台（端口 $CC_WEB_PORT，默认 5000）
#   ./start.sh update       → 升级 Python 依赖 + 检查增强引擎
#   ./start.sh -n "单位名称"  → 命令行模式（参数原样透传）
set -e
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

echo "== CyberCensus 环境检查 =="

# 1) Python 3.8+
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] 未找到 python3。Ubuntu/Debian: sudo apt install -y python3 python3-venv python3-pip"
  echo "    CentOS/RHEL:      sudo yum install -y python3"
  exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,8) else 1)'; then
  echo "[!] 需要 Python 3.8+，当前 $(python3 -V)"
  exit 1
fi
echo "[+] python3 $(python3 -V | cut -d' ' -f2)"

# 2) 虚拟环境（不污染系统；已存在则复用）
if [ ! -x "$here/.venv/bin/python" ]; then
  echo "[*] 首次运行：创建虚拟环境 .venv ..."
  python3 -m venv .venv || {
    echo "[!] 创建失败——缺 python3-venv。Ubuntu: sudo apt install -y python3-venv"
    exit 1
  }
  FIRST_RUN=1
fi
VPY="$here/.venv/bin/python"
"$VPY" -m ensurepip -q 2>/dev/null || true

# 3) 依赖检查：三个核心包全在就秒过，缺哪个补装哪个
MISSING=""
"$VPY" -c "import dns.resolver" 2>/dev/null || MISSING="$MISSING dnspython"
"$VPY" -c "import cryptography" 2>/dev/null || MISSING="$MISSING cryptography"
"$VPY" -c "import pypinyin" 2>/dev/null || MISSING="$MISSING pypinyin"
if [ -n "$MISSING" ]; then
  echo "[*] 缺少依赖:$MISSING —— 安装 requirements-cli.txt ..."
  "$VPY" -m pip install -q -U pip 2>/dev/null || true
  "$VPY" -m pip install -q -r "$here/requirements-cli.txt" \\
    || { echo "[!] 依赖安装失败（离线机器可 pip download 后离线装）"; exit 1; }
  echo "[+] 依赖安装完成"
else
  echo "[+] 依赖已就绪（跳过安装）"
fi

# 4) 增强引擎（tools/ 已自带则跳过；缺了提示可选更新）
if [ -x "$here/tools/nuclei" ]; then
  echo "[+] 增强引擎已就绪（subfinder/httpx/nuclei 自带）"
else
  echo "[-] tools/ 不完整：./start.sh update 可补齐（可选，不影响被动采集）"
fi

case "${1:-}" in
  update)
    echo "== 更新依赖与增强引擎 =="
    "$VPY" -m pip install -q -U -r "$here/requirements-cli.txt" || true
    exec "$VPY" "$here/cybercensus.py" --update-engines
    ;;
  "")
    PORT="${CC_WEB_PORT:-5000}"
    HOST="${CC_WEB_HOST:-0.0.0.0}"
    echo "== 启动 Web 控制台 http://$HOST:$PORT （Token 见启动输出）=="
    exec "$VPY" "$here/cybercensus.py" --web --web-host "$HOST" --web-port "$PORT"
    ;;
  *)
    exec "$VPY" "$here/cybercensus.py" "$@"
    ;;
esac
"""

README = """CyberCensus Linux 版（Web 控制台 + 命令行）
============================================

一键启动（推荐，CyberStrikeAI 式体验）：

    ./start.sh

会自动检查 python3/虚拟环境/依赖（缺什么装什么，全齐秒过），
然后启动 Web 控制台：浏览器访问 http://服务器IP:5000/?token=<启动时打印的Token>
网页上输入目标 → 选模式 → 开始/暂停/继续/停止 → 实时日志与资产台账 → 下载报告。
改端口：CC_WEB_PORT=8080 ./start.sh

命令行方式（等价）：

    ./start.sh -n "单位名称"          # 透传 CLI 参数
    ./cybercensus -d example.com     # 直接命令行
    ./start.sh update                # 升级依赖 + 检查增强引擎

tools/ 里自带 subfinder / httpx / nuclei，程序自动调用，不需要配 PATH。
nuclei-templates/ 是官方模板，nuclei 会自动使用。
需要图形界面时（带桌面的 Linux）：pip3 install customtkinter && python3 asm_gui.pyw

仅限自有资产或已获书面授权的目标使用。
"""


def _copy_tools(tools_dir, dst):
    os.makedirs(dst, exist_ok=True)
    missing = []
    for name in TOOL_NAMES:
        src = os.path.join(tools_dir, name)
        if not os.path.isfile(src):
            missing.append(name)
            continue
        out = os.path.join(dst, name)
        shutil.copy2(src, out)
        os.chmod(out, 0o755)
        print("  + tools/%s (%.1f MB)" % (name, os.path.getsize(out) / 1048576.0))
    if missing:
        print("  ! 未找到: %s（对应功能会自动跳过）" % ", ".join(missing))


def _copy_templates(src, dst):
    if not src or not os.path.isdir(src):
        print("  ! 未找到 nuclei 模板目录，跳过")
        return
    shutil.copytree(src, dst)
    print("  + nuclei-templates（%d 个文件）"
          % sum(len(fs) for _, _, fs in os.walk(dst)))


def _write(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.chmod(path, mode)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", default=os.path.join(ROOT, "build_tools"),
                    help="包含 subfinder / httpx / nuclei 的目录")
    ap.add_argument("--templates", default=os.path.join(ROOT, "nuclei-templates"),
                    help="nuclei 模板目录")
    args = ap.parse_args()

    os.makedirs(DIST, exist_ok=True)
    stage = tempfile.mkdtemp(prefix="cc_linux_")
    pkg = os.path.join(stage, NAME)
    os.makedirs(pkg)

    print("== 组装 Linux 包 ==")
    for name in TOP_FILES:
        src = os.path.join(ROOT, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(pkg, name))
            print("  + %s" % name)

    docs = os.path.join(ROOT, "docs")
    if os.path.isdir(docs):
        shutil.copytree(docs, os.path.join(pkg, "docs"))
        print("  + docs/（README 配图）")
    dicts = os.path.join(ROOT, "dicts")
    if os.path.isdir(dicts):
        shutil.copytree(dicts, os.path.join(pkg, "dicts"))
        print("  + dicts/（目录/子域名字典）")

    _copy_tools(args.tools, os.path.join(pkg, "tools"))
    _copy_templates(args.templates, os.path.join(pkg, "nuclei-templates"))

    _write(os.path.join(pkg, "cybercensus"), WRAPPER, 0o755)
    _write(os.path.join(pkg, "install.sh"), INSTALL, 0o755)
    _write(os.path.join(pkg, "start.sh"), START, 0o755)
    _write(os.path.join(pkg, "使用说明.txt"), README)

    tar_path = os.path.join(DIST, NAME + ".tar.gz")
    with tarfile.open(tar_path, "w:gz") as tar:
        tar.add(pkg, arcname=NAME)

    digest = _sha256(tar_path)
    with open(os.path.join(DIST, "SHA256SUMS-linux.txt"), "w",
              encoding="utf-8", newline="\n") as f:
        f.write("%s  %s\n" % (digest, os.path.basename(tar_path)))

    shutil.rmtree(stage, ignore_errors=True)
    print("完成：%s (%.1f MB)" % (tar_path, os.path.getsize(tar_path) / 1048576.0))


if __name__ == "__main__":
    main()
