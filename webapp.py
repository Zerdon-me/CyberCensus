#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
webapp.py —— CyberCensus Web 控制台（Linux 服务器部署 / 浏览器操作）

用法：
    python3 cybercensus.py --web --web-host 0.0.0.0 --web-port 12345
或
    python3 webapp.py                       # 默认 127.0.0.1:12345
    python3 webapp.py --port 8080 --host 0.0.0.0 --token mysecret

设计（部署在服务器端口上）：
    - 纯标准库 http.server，无 Flask/FastAPI 依赖——服务器上 pip 装不动也能跑
    - REST API：任务 CRUD / 启动 / 暂停 / 继续 / 停止 / 断点续扫 / 实时日志 / 台账
    - Token 认证（X-Auth-Token 头或 ?token= 参数）；默认随机生成并打印
    - 单页 UI（内嵌，无前端构建链）：目标输入 + 模式选择 + 实时日志 + 资产表
    - 扫描线程复用 run_pipeline（与 GUI/CLI 同一引擎），断点格式同 GUI

API 概览：
    GET  /api/status              服务与运行任务状态
    POST /api/scan                启动扫描 {target, mode, name?, domain?, ip?...}
    POST /api/pause               暂停当前扫描
    POST /api/resume              继续（暂停的继续跑 / 断点续扫）
    POST /api/stop                停止并输出（自动存断点）
    GET  /api/log?since=N         增量日志
    GET  /api/assets              当前台账（含分级）
    GET  /api/report              最近一次输出文件列表
    GET  /download/<file>         下载报告/CSV
"""
import argparse
import json
import os
import urllib.request
import re
import secrets
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cybercensus as cc   # noqa: E402

APP_VERSION = "web/" + cc.__version__
MAX_LOG = 4000
MAX_TARGETS = 20


# ----------------------------------------------------------------------------
# 任务管理器：一个服务同时只跑一个扫描（与 CLI 单进程语义一致）
# ----------------------------------------------------------------------------
class ScanJob(object):
    def __init__(self):
        self.thread = None
        self.engine = None
        self.stop_flag = threading.Event()
        self.paused = False
        self.state = "idle"        # idle/running/paused/stopping/done/error
        self.target_desc = ""
        self.started_at = 0.0
        self.finished_at = 0.0
        self.error = ""
        self.outdir = ""
        self.resume_file = ""
        self.logs = []             # [(ts, level, msg)]
        self.progress = (0, "")
        self.output_files = []     # 最近一次 output 的文件路径

    def log(self, msg, level="*"):
        self.logs.append((time.time(), level, str(msg)))
        if len(self.logs) > MAX_LOG:
            del self.logs[:len(self.logs) - MAX_LOG]


JOB = ScanJob()
JOB_LOCK = threading.Lock()
_ASSETS_EVAL_LOCK = threading.Lock()   # /api/assets 现场分级的静默互斥

# ---- 登录会话（HttpOnly Cookie，token 不再走 URL/GET 明文） ----
SESSIONS = {}            # sid -> 过期时间戳
SESSION_TTL = 2 * 3600   # 会话 2 小时
_LOGIN_FAILS = {}        # ip -> [首次失败时间, 失败次数]
LOGIN_MAX_FAILS = 5      # 5 次失败锁 5 分钟（防 token 爆破）
LOGIN_LOCKOUT = 300


def _session_new():
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = time.time() + SESSION_TTL
    # 顺手清过期会话
    now = time.time()
    for k in [k for k, v in SESSIONS.items() if v < now]:
        SESSIONS.pop(k, None)
    return sid


def _session_ok(sid):
    exp = SESSIONS.get(sid or "")
    if not exp or exp < time.time():
        SESSIONS.pop(sid or "", None)
        return False
    return True


def _client_ip(self):
    return self.client_address[0] if self.client_address else "?"


def _login_locked(ip):
    rec = _LOGIN_FAILS.get(ip)
    if not rec:
        return False
    first, cnt = rec
    if cnt >= LOGIN_MAX_FAILS and time.time() - first < LOGIN_LOCKOUT:
        return True
    if time.time() - first >= LOGIN_LOCKOUT:
        _LOGIN_FAILS.pop(ip, None)
    return False


def _login_fail(ip):
    rec = _LOGIN_FAILS.get(ip)
    now = time.time()
    if not rec or now - rec[0] >= LOGIN_LOCKOUT:
        _LOGIN_FAILS[ip] = [now, 1]
    else:
        rec[1] += 1


def _start_scan(payload):
    """启动扫描线程。payload: {target, mode, name, domain, ip, threads, out}"""
    if JOB.thread and JOB.thread.is_alive():
        return False, "已有任务在运行（%s）" % JOB.target_desc
    text = (payload.get("target") or "").strip()
    names, domains, ips = [], set(), set()
    if text:
        n2, d2, i2, errs = cc.parse_targets(text)
        if errs:
            return False, "目标解析失败: %s" % "；".join(errs[:3])
        names += n2
        domains |= d2
        ips |= i2
    for n in (payload.get("name") or "").split(","):
        if n.strip():
            names.append(n.strip())
    for d in (payload.get("domain") or "").split(","):
        if d.strip():
            domains.add(d.strip().lower())
    for i in (payload.get("ip") or "").split(","):
        if i.strip():
            ips.add(i.strip())
    if not (names or domains or ips or payload.get("nets")) \
            and payload.get("mode") not in ("intranet", "scope"):
        return False, "缺少目标：target / name / domain / ip 至少一项（筛选器模式=target 判定基准）"
    if len(names) + len(domains) + len(ips) > MAX_TARGETS:
        return False, "目标过多（上限 %d 个），分批扫描" % MAX_TARGETS

    mode = payload.get("mode") or "standard"
    if mode not in ("passive", "standard", "verify", "active",
                    "targeted", "custom", "intranet", "scope"):
        return False, ("mode 必须是 passive/standard/verify/active/"
                       "targeted/custom/intranet/scope")
    intranet = (mode == "intranet")
    intranet_nets = [str(x).strip() for x in (payload.get("nets") or [])
                     if str(x).strip()]
    # 自定义模式：阶段白名单（勾哪些跑哪些）
    phases = [str(p).strip() for p in (payload.get("phases") or [])
              if str(p).strip()]
    if mode == "custom" and not phases:
        return False, "自定义模式至少勾选一个阶段（phases 列表）"
    if mode == "targeted":
        mode_engine = "active"       # 定向=只测给定资产 → 端口/敏感路径全开
    elif mode == "custom":
        mode_engine = ("active" if "active3" in phases else
                       "verify" if "verify" in phases else "standard")
    elif mode == "scope":
        mode_engine = "standard"     # 筛选器：纯分类不触碰，无主动能力
    else:
        mode_engine = mode
    needs_auth = ((mode_engine in ("active", "verify"))
                  or mode in ("targeted", "intranet"))
    if needs_auth and not payload.get("authorized"):
        return False, "主动/定向/含主动类自定义需确认已获书面授权（authorized: true）"

    args = cc.build_args(mode_engine, platforms=[],
                         threads=int(payload.get("threads") or 20),
                         out=payload.get("out") or "cybercensus_out",
                         targeted=(mode == "targeted"),
                         phases=(phases if mode == "custom" else None),
                         intranet=intranet,
                         intranet_auto=bool(payload.get("auto_nets", True))
                         if intranet else True,
                         intranet_nets=intranet_nets)
    # 禁扫清单透传（payload 是数组 → 引擎吃逗号串）
    args.intranet_skip = ",".join(
        str(x).strip() for x in (payload.get("intranet_skip") or [])
        if str(x).strip())
    args.intranet_sensitive = bool(payload.get("intranet_sensitive", True))
    args.intranet_dirs = bool(payload.get("intranet_dirs"))
    args.intranet_follow = bool(payload.get("intranet_follow"))
    args.udp = bool(payload.get("udp"))   # build_args 已含 active 约束
    if mode == "scope":
        if not (names or domains or ips):
            return False, ("筛选器需要判定基准：target / name / domain / ip "
                           "至少一项（资产清单将逐一与基准比对）")
        if not (payload.get("scope_list") or payload.get("scope_file")):
            return False, ("筛选器需要资产清单：scope_list（粘贴文本）或 "
                           "scope_file（服务器本地路径）至少一项")
    if mode == "custom":
        # 勾选项与底层开关对齐：勾=开，不勾=关
        args.verify = "verify" in phases
        args.probe_found = "probe3" in phases
        args.no_probe = False
        args.no_ext = "ext" not in phases
        args.no_hints = "risk_hints" not in phases
        args.no_apps = "apps" not in phases
        args.no_providers = "providers" not in phases
        args.no_discover = "bootstrap" not in phases

    outdir = args.out
    resume = payload.get("resume") or ""
    if not resume:
        # 默认续扫：输出目录里最新断点
        try:
            cps = [os.path.join(outdir, n) for n in os.listdir(outdir)
                   if n.startswith("checkpoint_") and n.endswith(".json")]
            resume = max(cps, key=os.path.getmtime) if cps else ""
        except Exception:
            resume = ""

    desc = "%s%s%s" % ("名称" + str(names) if names else "",
                       "域" + str(domains) if domains else "",
                       "IP" + str(ips) if ips else "") or "unknown"

    JOB.stop_flag.clear()
    JOB.paused = False
    JOB.state = "running"
    JOB.target_desc = desc
    JOB.started_at = time.time()
    JOB.finished_at = 0.0
    JOB.error = ""
    JOB.outdir = outdir
    JOB.resume_file = resume
    JOB.logs = []
    JOB.output_files = []
    if resume:
        JOB.log("从断点继续: %s" % os.path.basename(resume), "#")

    def work():
        try:
            def on_engine(eng):
                JOB.engine = eng
                JOB._last_engine = eng

            cc.LOG_HOOK = lambda m, lv="*": JOB.log(m, lv)
            cc.PROGRESS_HOOK = lambda p, t="": JOB.__dict__.update(
                {"progress": (p, t)})
            if mode == "scope":
                # 筛选器：清单来自网页粘贴文本或服务器本地文件路径
                scope_items = [x.strip() for x in
                               re.split(r"[\n,;]+",
                                        str(payload.get("scope_list") or ""))
                               if x.strip()]
                if payload.get("scope_file"):
                    args.scope_file = str(payload["scope_file"]).strip()
                if scope_items:
                    args.scope = scope_items
                path = cc.run_scope_check(args, domains=sorted(domains))
                JOB.log("筛选完成：%s" % path, "+")
                JOB.output_files = _collect_output_files(outdir)
                JOB.state = "done"
                return
            eng, files, jp, mp = cc.run_pipeline(
                args, names, domains, ips,
                should_stop=JOB.stop_flag.is_set, do_output=True,
                resume=resume, engine_cb=on_engine)
            # 服务器部署场景：报告/CSV 直接落盘即交付物，网页可下载
            JOB.output_files = _collect_output_files(outdir)
            JOB.state = "done"
        except Exception:
            JOB.error = traceback.format_exc()[-2000:]
            JOB.log("扫描异常: %s" % JOB.error.splitlines()[-1], "!")
            JOB.state = "error"
        finally:
            JOB.finished_at = time.time()
            # _last_engine 已由 engine_cb 挂出（留给 /api/assets 查台账）；
            # 活引用清掉，暂停/继续只对运行中的任务有效
            JOB.engine = None

    JOB.thread = threading.Thread(target=work, daemon=True)
    JOB.thread.start()
    return True, "started"


def _collect_output_files(outdir):
    """收集输出目录里最新的台账/报告文件（按修改时间，取最近 12 个）。"""
    exts = (".csv", ".md", ".html", ".json")
    out = []
    try:
        for n in os.listdir(outdir):
            if n.endswith(exts) and not n.startswith(("checkpoint_", "baseline")):
                p = os.path.join(outdir, n)
                out.append((os.path.getmtime(p), p))
        out.sort(reverse=True)
        return [p for _m, p in out[:12]]
    except Exception:
        return []


# ----------------------------------------------------------------------------
# HTTP Handler
# ----------------------------------------------------------------------------
_INDEX_HTML = None   # 惰性加载


class Handler(BaseHTTPRequestHandler):
    server_version = APP_VERSION

    # ---- 认证 ----
    def _authed(self):
        # 1) 会话 Cookie（登录框下发，HttpOnly）
        c = self.headers.get("Cookie", "")
        m = re.search(r"(?:^|;\s*)cc_session=([A-Za-z0-9_\-]+)", c)
        if m and _session_ok(m.group(1)):
            return True
        # 2) 头/token 参数（脚本调用兼容；测试桩直接设 webapp.TOKEN）
        tok = self.headers.get("X-Auth-Token", "")
        if not tok:
            q = self.path.split("?", 1)
            if len(q) == 2:
                m2 = re.search(r"[?&]token=([^&]+)", "?" + q[1])
                tok = m2.group(1) if m2 else ""
        return tok == TOKEN

    def _deny(self):
        self._json(401, {"error": "token 无效——用启动时打印的 token 认证"})

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path, ctype):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except Exception:
            self._json(404, {"error": "文件不存在"})
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        fname = os.path.basename(path).encode("utf-8").decode("latin-1")
        self.send_header("Content-Disposition",
                         'attachment; filename="%s"' % fname)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):   # 静默默认访问日志
        try:
            with open("packaging/_webit_log.txt", "a", encoding="utf-8") as _f:
                _f.write("[srv] %s\n" % (fmt % args))
        except Exception:
            pass

    # ---- 路由 ----
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            # 未登录也返回页面框架（HTML 无敏感数据）——前端 JS 检测 401
            # 会显示登录框、隐藏控制台；登录成功后才拉真实数据
            return self._serve_index()
        if path.startswith("/api/"):
            if not self._authed():
                return self._deny()
            return self._api_get(path)
        if path.startswith("/download/"):
            if not self._authed():
                return self._deny()
            name = path[len("/download/"):]
            for p in JOB.output_files:
                if os.path.basename(p) == name:
                    ctype = ("text/markdown" if name.endswith(".md")
                             else "text/html" if name.endswith(".html")
                             else "text/csv" if name.endswith(".csv")
                             else "application/json")
                    return self._file(p, ctype)
            return self._json(404, {"error": "不在可下载列表"})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/login":
            return self._api_login()
        if not self._authed():
            return self._deny()
        try:
            n = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            payload = {}
        return self._api_post(path, payload)

    def _api_login(self):
        """登录框提交：body {token: ...} → 成功下发 HttpOnly 会话 Cookie。"""
        ip = _client_ip(self)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            payload = {}
        tok = str(payload.get("token") or "")
        if _login_locked(ip):
            return self._json(429, {"ok": False,
                                    "error": "失败次数过多，5 分钟后再试"})
        if not tok or tok != TOKEN:
            _login_fail(ip)
            left = max(0, LOGIN_MAX_FAILS - _LOGIN_FAILS.get(ip, [0, 0])[1])
            return self._json(401, {"ok": False,
                                    "error": "token 不正确" + (
                                        "（剩 %d 次尝试）" % left if left else "")})
        _LOGIN_FAILS.pop(ip, None)
        sid = _session_new()
        body = json.dumps({"ok": True}, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie",
                         "cc_session=%s; HttpOnly; SameSite=Strict; "
                         "Path=/; Max-Age=%d" % (sid, SESSION_TTL))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # ---- GET API ----
    def _api_get(self, path):
        if path == "/api/status":
            running = JOB.thread and JOB.thread.is_alive()
            return self._json(200, {
                "version": cc.__version__,
                "state": JOB.state if running or JOB.state != "idle" else "idle",
                "target": JOB.target_desc,
                "progress": JOB.progress,
                "started_at": JOB.started_at,
                "elapsed": round((JOB.finished_at or time.time()) - JOB.started_at, 1)
                           if JOB.started_at else 0,
                "paused": bool(getattr(JOB.engine, "paused", False)) if JOB.engine else JOB.paused,
                "resume_file": JOB.resume_file,
                "error": JOB.error,
            })
        if path == "/api/log":
            since = 0
            m = re.search(r"[?&]since=(\d+)", self.path)
            if m:
                since = int(m.group(1))
            items = JOB.logs[since:since + 500]
            return self._json(200, {
                "total": len(JOB.logs),
                "items": [{"t": t, "l": lv, "m": msg} for t, lv, msg in items],
            })
        if path == "/api/assets":
            eng = JOB.engine or getattr(JOB, "_last_engine", None)
            if not eng:
                return self._json(200, {"assets": [], "note": "暂无数据"})
            # 5 秒缓存：界面每 2 秒轮询，不必每次都现场分级
            now = time.time()
            cache = getattr(JOB, "_assets_cache", None)
            if cache and now - cache[0] < 5:
                return self._json(200, {"assets": cache[1]})
            # 现场分级一次，让界面能边扫边看。
            # 静默：evaluate() 内部的「阶段4」等日志不该跟着 2 秒轮询刷屏。
            # 加锁防并发：静默窗口若与扫描线程日志交错，会互吞日志
            with _ASSETS_EVAL_LOCK:
                _hook = cc.LOG_HOOK
                cc.LOG_HOOK = None
                try:
                    eng._merge_placeholders()
                    eng.evaluate()
                except Exception:
                    pass
                finally:
                    cc.LOG_HOOK = _hook
            rows = []
            for a in eng.assets.values():
                rows.append({
                    "host": a.host, "ip": a.ip, "port": a.port,
                    "scheme": a.scheme, "status": a.status,
                    "title": a.title, "confidence": a.confidence,
                    "tech": a.tech, "findings": len(a.findings),
                    "source": ",".join(sorted(a.source))[:60],
                })
            rows.sort(key=lambda r: (r["confidence"], r["host"]))
            JOB._assets_cache = (now, rows)
            return self._json(200, {"assets": rows})
        if path == "/api/update":
            rel = cc.fetch_latest_release(timeout=12)
            globals()["_REL_CACHE"] = rel or {}
            cur = cc.__version__
            latest = (rel or {}).get("version", "")
            has_new = bool(latest and cc.compare_versions(latest, cur) > 0)
            mirrors = cc.package_mirrors((rel or {}).get("packages") or {},
                                         "CyberCensus-linux-x86_64.tar.gz")
            return self._json(200, {
                "current": cur, "latest": latest, "has_update": has_new,
                "notes": (rel or {}).get("notes", ""),
                "page": (rel or {}).get("page", ""),
                "mirrors": mirrors,
                "checked_at": int(time.time()),
            })
        if path == "/api/report":
            return self._json(200, {"files": [os.path.basename(p)
                                              for p in JOB.output_files]})
        return self._json(404, {"error": "not found"})

    # ---- POST API ----
    def _api_post(self, path, payload):
        if path == "/api/scan":
            ok, msg = _start_scan(payload)
            return self._json(200 if ok else 400,
                              {"ok": ok, "msg": msg})
        if path == "/api/pause":
            if not JOB.engine:
                return self._json(400, {"ok": False, "msg": "无运行中任务"})
            JOB.engine.paused = True
            JOB.state = "paused"
            JOB.log("已暂停（界面请求）", "!")
            return self._json(200, {"ok": True, "msg": "paused"})
        if path == "/api/resume":
            eng = JOB.engine
            if eng and getattr(eng, "paused", False):
                eng.paused = False            # 暂停的继续跑
                JOB.state = "running"
                return self._json(200, {"ok": True, "msg": "resumed in place"})
            # 没活引擎但有断点 → 断点续扫
            if not (JOB.thread and JOB.thread.is_alive()):
                text = str((payload or {}).get("target") or "").strip()
                out2 = str((payload or {}).get("out") or "").strip()
                if not text and not out2 and not JOB.resume_file:
                    return self._json(
                        400, {"ok": False,
                              "msg": "无运行中任务；断点续扫需 body 带 out "
                                     "（指向有断点的输出目录）"})
                payload2 = dict(payload)
                payload2["resume"] = payload.get("resume") or JOB.resume_file
                ok, msg = _start_scan(payload2)
                return self._json(200 if ok else 400, {"ok": ok, "msg": msg})
            return self._json(400, {"ok": False, "msg": "任务未暂停"})
        if path == "/api/stop":
            if not (JOB.thread and JOB.thread.is_alive()):
                return self._json(400, {"ok": False, "msg": "无运行中任务"})
            JOB.state = "stopping"
            JOB.stop_flag.set()               # run_pipeline 收尾存断点+分级
            return self._json(200, {"ok": True,
                                    "msg": "stopping（自动保存断点并分级输出）"})
        if path == "/api/update-download":
            url = str(payload.get("url") or "")
            if not re.match(
                    r"^https://(github\.com/|objects\.githubusercontent\.com/|"
                    r"gitcode\.com/|api\.gitcode\.com/|gh-proxy\.com/)", url):
                return self._json(400, {"ok": False,
                                        "msg": "仅允许发行包镜像域名"})
            dest = os.path.join(os.getcwd(),
                                "CyberCensus-linux-x86_64.update.tar.gz")
            JOB.log("开始下载新版包: %s" % url, "#")

            def dl(install):
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "cc"})
                    with urllib.request.urlopen(req, timeout=60) as r:
                        total = int(r.headers.get("Content-Length") or 0)
                        done = 0
                        with open(dest + ".part", "wb") as f:
                            while True:
                                chunk = r.read(1 << 20)
                                if not chunk:
                                    break
                                f.write(chunk)
                                done += len(chunk)
                                JOB.log("  下载中 %.1f/%s MB"
                                        % (done / 1048576.0,
                                           "%.1f" % (total / 1048576.0)
                                           if total else "?"), "*")
                    if os.path.exists(dest):
                        os.remove(dest)
                    os.rename(dest + ".part", dest)
                    JOB.log("新版包已下载: %s" % dest, "+")
                    if not install:
                        return
                    # 一键全自动：SHA 校验（尽力）→ 原地解压覆盖 → 日志提示重启
                    sums = cc.package_mirrors(_REL_CACHE or {},
                                              "SHA256SUMS-linux.txt")
                    if sums:
                        try:
                            with urllib.request.urlopen(sums[0], timeout=30) as r:
                                oksum = cc.verify_sha256_sums(
                                    dest, r.read().decode("utf-8", "replace"))
                            JOB.log("SHA256 校验: %s"
                                    % ("通过" if oksum else "不符已删除"), "+")
                            if oksum is False:
                                os.remove(dest)
                                return
                        except Exception:
                            JOB.log("校验和获取失败（跳过校验）", "!")
                    JOB.log("正在解压安装到当前目录…", "#")
                    ok, msg = cc.apply_linux_update(dest, os.getcwd())
                    JOB.log(("[+] " if ok else "[!] ") + msg, "+" if ok else "!")
                    if ok:
                        JOB.log("安装完成：./start.sh 重启后即为新版", "+")
                except Exception as e:
                    JOB.log("更新失败: %s" % str(e)[:150], "!")

            install = bool(payload.get("install"))
            threading.Thread(target=dl, args=(install,), daemon=True).start()
            return self._json(200, {"ok": True,
                                    "msg": "后台下载中，日志可见进度"})
        return self._json(404, {"error": "not found"})

    # ---- 单页 UI ----
    def _serve_index(self):
        global _INDEX_HTML
        if _INDEX_HTML is None:
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "webapp_index.html")
            try:
                with open(p, "r", encoding="utf-8") as f:
                    _INDEX_HTML = f.read()
            except Exception:
                _INDEX_HTML = ("<h1>CyberCensus Web</h1><p>webapp_index.html "
                               "缺失，REST API 仍可用（见 webapp.py 文档）。</p>")
        body = _INDEX_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


# 共享核心（parse_targets/build_args 均在 cybercensus 中，GUI 与 Web 同源）

_REL_CACHE = {}

TOKEN = ""
HOST = "127.0.0.1"
PORT = 12345


def main():
    global TOKEN, HOST, PORT
    p = argparse.ArgumentParser(description="CyberCensus Web 控制台")
    p.add_argument("--host", default="127.0.0.1", help="监听地址（对外用 0.0.0.0）")
    p.add_argument("--port", type=int, default=12345, help="监听端口（默认 12345）")
    p.add_argument("--token", default="", help="访问令牌（缺省随机生成并打印）")
    a = p.parse_args()
    HOST, PORT = a.host, a.port
    TOKEN = a.token or secrets.token_urlsafe(16)

    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print("CyberCensus Web 控制台 %s" % APP_VERSION)
    print("  地址: http://%s:%d" % (HOST, PORT))
    print("  Token: %s   （访问时带 ?token=... 或 X-Auth-Token 头）" % TOKEN)
    print("  对外开放请用 --host 0.0.0.0 并妥善保管 token；HTTPS 建议挂 Nginx 反代")
    srv.serve_forever()


if __name__ == "__main__":
    main()
