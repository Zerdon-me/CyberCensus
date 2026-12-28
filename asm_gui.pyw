#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
asm_gui.pyw —— 暴露面测绘工具 图形界面（现代深色主题）

依赖：customtkinter（双击 启动界面.bat 会自动安装，或手动 pip install customtkinter）

启动方式（任选其一）：
  1. 双击 启动界面.bat
  2. 双击本文件（.pyw 由 pythonw 运行，无黑窗口）
  3. 命令行： pyw -3.11 asm_gui.pyw

自检（构建界面后立即销毁，验证无异常）：
  py -3.11 asm_gui.pyw --smoke

打包成单个 exe（可选）：
  pyinstaller --onefile --windowed --collect-all customtkinter asm_gui.pyw
"""

import argparse
import csv
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser

# PyInstaller 单文件模式下 __file__ 指向临时解压目录（_MEIPASS），
# config.json / 输出目录必须定位到 exe 所在目录
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import cybercensus                # noqa: E402
import providers as prov_layer  # noqa: E402
import tool_updater               # noqa: E402

try:
    import customtkinter as ctk
except ImportError:
    import tkinter as tk
    from tkinter import messagebox
    _r = tk.Tk()
    _r.withdraw()
    messagebox.showerror(
        "缺少界面依赖",
        "未安装 customtkinter。\n\n请先运行：\n    pip install customtkinter\n\n"
        "或直接双击 启动界面.bat（会自动安装）。")
    raise SystemExit(1)

from tkinter import messagebox, filedialog, Menu, PhotoImage  # noqa: E402

APP_TITLE = "CyberCensus v%s · 暴露面测绘工具" % cybercensus.__version__

# ---------------------------------------------------------------------------
# i18n：中英双语。tr("key") 取当前语言文案；缺 key 回退中文。
# 语言保存在 .ui_lang（zh / en），启动时恢复。
# ---------------------------------------------------------------------------
I18N = {
    "zh": {},   # 中文是源语言，直接写 key
    "en": {
        "被动": "Passive", "标准": "Standard", "复核": "Verify", "主动": "Active",
        "资产列表": "Assets", "APP 应用": "Apps", "运行日志": "Log",
        "分类总览": "Breakdown",
        "扫描完成后这里会显示资产分类汇总（WEB / 非WEB / 云 / APP / 敏感发现 / 来源贡献）。\n":
            "Asset breakdown appears here after the scan "
            "(WEB / non-WEB / cloud / apps / findings / source stats).\n",
        "定时巡航": "Scheduler",
        "开始测绘": "Start Scan", "停止并输出": "Stop & Save",
        "生成报告…": "Export Report…", "打开输出文件夹": "Open Output Folder",
        "⏹ 停止并输出": "⏹ Stop & Save",
        "⬇  生成报告…": "⬇  Export Report…",
        "📁 打开输出文件夹": "📁 Open Output Folder",
        "🌐 查看网页报告": "🌐 View HTML Report",
        "📄 查看MD报告": "📄 View MD Report",
        "☑ 取消全选": "☑ Deselect All", "☐ 全选": "☐ Select All",
        "查看网页报告": "View HTML Report", "查看MD报告": "View MD Report",
        "全选": "Select All", "取消全选": "Deselect All",
        "标记确认": "Confirm", "标记疑似": "Suspect",
        "标记存疑": "Reject",
        "复制URL": "Copy URL", "复制主机": "Copy Host",
        "导出选中CSV": "Export CSV",
        "确认资产": "Confirmed", "疑似资产": "Suspected", "剔除（存疑）": "Rejected",
        "测绘目标": "Target", "扫描模式": "Scan Mode",
        "测绘平台": "Platforms", "增强引擎": "Engines", "配置": "Config",
        "主题": "Theme", "高级参数": "Advanced", "就绪": "Ready",
        "筛选器": "Filter", "筛选器模式：只分类清单，不扫描不触碰目标。":
            "Filter mode: classify list only, never touches the target.",
        "自定义": "Custom",
        "✓ 定向模式：只测上方输入的 IP/域名（端口+Web+敏感路径），不发现新资产；多个目标空格/逗号分隔，支持 1.1.1.1/24 网段":
            "✓ Targeted: only test the given IPs/domains (ports+web+sensitive paths), "
            "no asset discovery; multi-targets by space/comma, CIDR like 1.1.1.1/24 supported",
        "自定义模式：至少勾选一个功能点": "Custom: tick at least one function",
        "自定义模式：只勾了发现类——只做信息收集，不触碰目标":
            "Custom: discovery only — no target is touched",
        "自定义模式：只勾了测试类——只测上方给定范围资产，不发现新资产":
            "Custom: testing only — scans the given scope, discovers nothing new",
        "自定义模式：勾了 %d 个功能点": "Custom: %d functions enabled",
        "✓ 定向模式默认：敏感文件/端口扫描开（需授权）—— 高级参数可调整":
            "✓ Targeted: sensitive paths & port scan on (auth required)",
        "请输入单位名称 / 域名 / IP / 网段\n"
                "可输入多个，空格或逗号分隔，例如：\n"
                "  example.com 2.2.2.2 1.1.1.1/24 某公司简称":
            "Enter unit name / domain / IP / CIDR\n"
                "Multiple targets by space/comma, e.g.:\n"
                "  example.com 2.2.2.2 1.1.1.1/24 Company",
        "缺少目标": "Missing targets",
        "自定义模式：逐项勾选要跑的功能（不勾的不跑）；只勾测试类=只测给定范围资产。":
            "Custom: tick every function to run (unticked is skipped); "
            "testing-only = scan given scope only.",
        "// PHASES  ·  自定义功能点（勾=跑，不勾=跳过）":
            "// PHASES  ·  Custom functions (tick = run)",
        "资产发现（会扩张范围）": "Discovery (expands scope)",
        "测试执行（只碰已知资产）": "Testing (known assets only)",
        "全选": "All", "全不选": "None", "反选": "Invert",
        "仅测试类": "Test only",
        "输入名称→找官网域名": "Name -> find official site",
        "搜索引擎找内容线索": "Search engine content leads",
        "子域名挖掘（被动，不碰目标）": "Subdomain mining (passive)",
        "统计ID/令牌反查资产": "Stat-ID / token pivot",
        "证书组织名反查资产": "Cert org pivot",
        "同IP旁站反查": "Same-IP neighbor lookup",
        "搜索引擎找后台/泄露": "Dork: backends / leaks",
        "公众号文章挖域名": "WeChat article mining",
        "应用商店找APP": "App store discovery",
        "测绘平台查资产(FOFA/鹰图等)": "Cyber-map providers",
        "历史URL归档(Wayback)": "Wayback archive",
        "ASN网段资产": "ASN netblock assets",
        "外部工具联动(subfinder子域名等)": "External tools (subfinder etc.)",
        "内网": "Intranet", "内网资产": "Intranet Assets",
        "断网环境专用：本机网卡网段自动探测 + 存活/服务/域控识别 + NetBIOS/PTR/内网DNS主机名——全程不访问外网":
            "Offline intranet: auto-detect local subnets + alive/service/DC "
            "discovery + NetBIOS/PTR/DNS names — never touches the internet",
        "内网离线资产发现 · 零外网": "Intranet discovery · zero internet",
        "存活扫描": "Alive scan", "服务识别": "Service ID", "域控发现": "DC discovery",
        "// INTRANET  ·  内网资产（发现即登记，不参与外网证据分级）":
            "// INTRANET  ·  intranet assets (discover = register)",
        "自动探测本机网卡网段": "Auto-detect local subnets",
        "✓ 内网模式：本机网卡网段自动探测 + 存活/服务/域控识别 + 主机名枚举，全程不访问外网；目标框可填 CIDR 精确指定网段（如 10.0.0.0/24）":
            "✓ Intranet: local subnets + alive/service/DC + names, no internet; "
            "CIDRs in the target box (e.g. 10.0.0.0/24)",
        "// INTRANET  ·  内网资产 %d 条（发现即登记，不参与外网证据分级）":
            "// INTRANET  ·  %d intranet assets",
        "端口扫描": "Port scan",
        "疑似资产存活复核": "Verify suspects",
        "HTTP存活探测": "HTTP alive probe",
        "敏感文件探测(.git/.env/备份)": "Sensitive files (.git/.env)",
        "robots/sitemap路径采集": "robots/sitemap harvest",
        "APP包提域名(本地文件)": "App package analysis",
        "JS文件挖接口/密钥": "JS secrets mining",
        "判定基准：%s": "Attribution basis: %s",
        "选择待分类的资产清单（每行一个 URL/域名/IP）":
            "Pick asset list to classify (one URL/domain/IP per line)",
        "缺少判定基准": "Missing attribution basis",
        "筛选器需要判定基准：请先在上方目标框输入单位名称/域名/IP"
        "（资产清单将逐一与基准比对，判定 属于/相似/无关）。":
            "Filter needs a basis: enter unit name/domain/IP in the target box"
            " first; the list will be classified as in-scope/similar/unrelated.",
        "配置平台 Key…": "Configure API Keys…",
        "关于 / 使用条款": "About / Terms",
        "检查 / 更新增强引擎": "Check / Update Engines",
        "暴露面测绘  //  ATTACK SURFACE INTELLIGENCE":
            "Internet Exposure Mapping  //  ATTACK SURFACE INTELLIGENCE",
        "● 未配 Key 也可运行：8 个本地被动源":
            "● Works without API keys: 8 passive sources",
        "未安装的引擎自动跳过（纯被动仅 subfinder）":
            "Missing engines are skipped (passive uses subfinder only)",
        "选": "Sel", "分类": "Class", "主机": "Host", "IP": "IP",
        "端口": "Port", "标题": "Title", "敏感发现": "Findings",
        "归属说明": "Attribution", "云": "Cloud",
        "应用名": "App", "开发者": "Developer", "包名": "Bundle ID",
        "归属依据": "Basis",
        "任务": "Task", "周期": "Interval", "上次运行": "Last Run",
        "● 就绪": "● Ready", "● 运行中": "● Running",
        "● 扫描完成": "● Scan Complete", "● 未发现资产": "● No Assets",
        "● 出错": "● Error", "● 报告已生成": "● Report Ready",
        "● 报告生成失败": "● Report Failed",
        "● 已复制 %d 条": "● Copied %d", "● 已导出选中资产": "● Exported",
        "0.zone 零零信安": "0.zone", "鹰图 Hunter": "Hunter",
        "ZoomEye 知道创宇": "ZoomEye", "360 Quake": "Quake",
        "下次运行": "Next Run", "状态": "Status",
        "搜索主机 / IP / 标题…": "Search host / IP / title…",
        "点击上方卡片筛选；再次点击取消 · 双击资产行可人工复核":
            "Click a card to filter; click again to reset · double-click a row to review",
        "// THEME  ·  主题": "// THEME",
        "// LANGUAGE  ·  语言": "// LANGUAGE",
        # —— 侧栏分区 / 目标区 ——
        "// 01  PLATFORMS  ·  测绘平台": "// 01  PLATFORMS",
        "// 02  ENGINES  ·  增强引擎（本机安装）": "// 02  ENGINES (LOCAL)",
        "// 03  CONFIG  ·  配置": "// 03  CONFIG",
        "// TARGET  ·  测绘目标": "// TARGET  ·  TARGET",
        "名称 / 域名 / IP / 网段 · 支持多个": "Name / domain / IP / CIDR · multiple",
        "单位名称 / 域名 / IP / 网段 —— 空格或逗号分隔":
            "Org name / domain / IP / CIDR — separate by space or comma",
        "AUTO-DETECT · 自动识别输入类型…": "AUTO-DETECT · detecting input type…",
        "识别：": "Detected: ", "名称×%d": "name×%d", "域名×%d": "domain×%d",
        "IP×%d": "IP×%d",
        "// MODE  ·  扫描模式（点击卡片切换）": "// MODE  ·  Scan Mode (click a card)",
        "我已获得书面授权（主动模式必勾）":
            "I have written authorization (required for active mode)",
        "待开始": "idle", "准备": "prepare", "扫描": "scanning",
        "100%% · 用时 %s": "100%% · elapsed %s",
        "0% · 估算中…": "0% · estimating…",
        "%d%% · %s · 估算中…": "%d%% · %s · estimating…",
        "%d%% · %s · 约剩 %s": "%d%% · %s · ~%s left",
        "%s · 当前阶段较慢…": "%s · current stage is slow…",
        "⏹ 停止监控": "⏹ Stop Monitor", "0% · 出错": "0% · error",
        "⚙  高级参数 // ADVANCED": "⚙  Advanced // ADVANCED",
        # —— 模式说明 / 能力标签 / 统计卡片 ——
        "不向目标发送任何请求；仅 subfinder 属于纯被动外部工具":
            "Sends no requests to targets; only subfinder (pure passive)",
        "只探测主域名建立锚点，httpx / wafw00f 参与":
            "Probes main domains for anchors; httpx / wafw00f engaged",
        "对疑似资产补一次 HTTP 复核（会触碰目标）":
            "HTTP re-verification of suspected assets (touches targets)",
        "端口扫描 + Web 指纹 + 敏感路径 + nuclei（需授权）":
            "Port scan + web fingerprint + sensitive paths + nuclei (auth required)",
        "零触碰": "No-touch", "锚点探测": "Anchor probe", "存活复核": "Alive check",
        "端口扫描": "Port scan", "敏感路径": "Sens. paths", "8 被动源": "8 passive",
        "被动源": "Passive src",
        "A ≥ 1 或 B ≥ 2 · 点击筛选": "A ≥1 or B ≥2 · click to filter",
        "B = 1 或 C ≥ 1 · 点击筛选": "B =1 or C ≥1 · click to filter",
        "无关联证据 · 点击筛选": "No evidence · click to filter",
        "确认 · 强证据 ≥1": "Confirmed · strong evidence ≥1",
        "疑似 · 较强证据 ≥2": "Suspected · medium evidence ≥2",
        "剔除 · 证据不足": "Rejected · insufficient evidence",
        "已选 0": "Selected 0", "已选 %d": "Selected %d",
        "仅显示：%s（%d / 共 %d）· 再次点击卡片恢复全部":
            "Showing: %s (%d / %d) · click the card again to reset",
        "显示全部 %d 个资产 · 点击卡片筛选；再次点击取消 · 双击资产行可人工复核":
            "Showing all %d assets · click a card to filter; click again to reset · double-click a row to review",
        "存疑/剔除": "Reject",
        # —— 定时巡航 ——
        "任务文件": "Tasks file", "浏览…": "Browse…", "刷新": "Refresh",
        "+ 当前目标": "+ Add current", "■ 停止": "■ Stop",
        "▶ 启动后台巡航": "▶ Start Daemon", "立即执行一次": "Run Due Now",
        "任务文件不存在：%s": "Tasks file not found: %s",
        "任务文件解析失败：%s": "Failed to parse tasks file: %s",
        "共 %d 个任务；状态文件：%s.state.json": "%d tasks; state file: %s.state.json",
        "后台巡航运行中（PID %s），日志：cybercensus_cruise.log":
            "Daemon running (PID %s), log: cybercensus_cruise.log",
        "后台巡航已停止": "Daemon stopped",
        "正在执行本轮到期任务（PID %s）…": "Running due tasks (PID %s)…",
        "后台巡航已退出（rc=%s）": "Daemon exited (rc=%s)",
        # —— 高级参数对话框 ——
        "// ADVANCED  ·  高级参数（修改后立即生效）":
            "// ADVANCED  ·  changes apply immediately",
        "高级参数 · CyberCensus": "Advanced · CyberCensus",
        "并发线程": "Threads", "每平台取几页": "Pages / source",
        "调试：显示平台查询语句": "Debug: show queries",
        "端口扫描范围": "Port range", "自定义端口": "Custom ports",
        "扫全部65535端口(很慢)": "All 65535 ports (slow)", "扫主IP所在C段(需授权)": "Scan /24 (auth req)",
        "UDP端口探测(需授权,慢)": "UDP probe (auth, slow)",
        "输出目录": "Output dir",
        "敏感文件探测(.git/.env/备份/后台)":
            "Sensitive files (.git/.env/backups)",
        "本机装的外部工具参与(subfinder等)":
            "Use local engines (subfinder etc.)",
        "扫完通知机器人": "Notify webhook",
        "钉钉/企业微信/飞书机器人 URL（可选）":
            "DingTalk/WeCom/Feishu bot URL (optional)",
        "APP/小程序包(本地)": "APP packages",
        "APK / .wxapkg 文件或目录，多个用 ; 分隔（本地静态扫描）":
            "APK / .wxapkg files or dir, ; separated (static scan)",
        "外部理解结果JSON(可选)": "Intel JSON (opt)",
        "外部模型/子 agent 产出的 intel.json（别名/查询词/候选域）":
            "intel.json from external model/agent (aliases/queries/candidates)",
        "快速模式：跳过慢阶段换速度（覆盖会下降）":
            "Fast mode (less coverage)",
        "采集 robots/sitemap/前端接口路径":
            "Harvest robots/sitemap/API paths",
        "测绘平台按名称关键词搜(区县短名用)":
            "Provider keyword search",
        "目标 ASN(运营商网段)": "Target ASN",
        "AS12345（可多个，逗号分隔）；只列宣告网段作线索":
            "AS12345 (multiple, comma separated); lists announced prefixes as leads",
        "扫这些网段(需授权!上限4096 IP)":
            "Scan nets (auth! 4096 IP max)",
        "持续监控(分钟)": "Watch (min)",
        "分钟；0=关闭。每轮扫描结束自动重扫并对比基线（Ctrl+C/关闭窗口停止）":
            "min; 0=off. Auto re-scan & compare baseline each round (Ctrl+C stops)",
        "资产范围文件(客户清单)": "Scope file",
        "每行一个 URL/域名/IP，结果标注为 范围内/相似/无关":
            "One URL/domain/IP per line; results tagged in-scope/similar/other",
        "只看范围内/相似资产(过滤无关)": "In-scope only (filter)",
        "报告保留(轮数)": "Keep reports",
        "轮；0=不清理。长期巡航建议 20~50，只删旧报告不动基线":
            "rounds; 0=keep all. For long cruises 20~50 is recommended",
        "端口字典(自定义列表)": "Ports dict file",
        "端口字典文件：每行/逗号分隔，支持 8000-8100 与 # 注释":
            "Ports file: per-line/comma separated, ranges 8000-8100, # comments",
        "提示：平台翻页越多越慢、越费配额；全端口扫描建议仅在授权窗口期使用。":
            "More pages = slower & more quota; full-port scans only in authorized windows.",
        "完成": "Done", "关闭": "Close", "文件…": "File…", "目录…": "Dir…",
        # —— 引擎更新对话框 ——
        "// ENGINE UPDATE  ·  官方 Release 自动升级":
            "// ENGINE UPDATE  ·  official releases",
        "subfinder / httpx / nuclei 来自 ProjectDiscovery 官方；"
        "wafw00f 随发布包更新。下载失败会自动尝试镜像。":
            "subfinder / httpx / nuclei come from ProjectDiscovery official releases; "
            "wafw00f updates with the release package. Mirrors are tried on failure.",
        "点击「检查更新」查看本地版本与官方最新版本。\n":
            "Click \"Check\" to compare local versions with official latest.\n",
        "检查更新": "Check", "一键更新": "Update All", "更新模板": "Update Templates",
        "⚡ 一键更新并重启": "⚡ One-click Update",
        "⬇ 仅下载完整包": "⬇ Download Bundle Only",
        "✓ SHA256 校验通过": "✓ SHA256 verified",
        "⚠ 未取得校验和（跳过校验）": "⚠ No checksum available (skipped)",
        "已下载，正在校验 SHA256…": "Downloaded, verifying SHA256…",
        "校验失败：文件哈希与官方 SHA256SUMS 不符，已删除，请重试。":
            "Checksum mismatch — file deleted, please retry.",
        "正在准备安装…": "Preparing install…",
        "✓ 准备完成，正在重启到 v%s…（窗口即将关闭）":
            "✓ Ready, restarting to v%s… (window will close)",
        "安装准备失败：%s": "Install prep failed: %s",
        # —— 条款 / 关于 ——
        "使用条款确认 · CyberCensus": "Terms Confirmation · CyberCensus",
        "// 使用前请确认": "// BEFORE YOU USE",
        "CyberCensus 仅限自有资产或已获明确书面授权的目标使用":
            "CyberCensus is for your own assets or explicitly authorized targets only",
        "我已阅读并同意 TERMS.md，且仅对自有或已获书面授权的目标使用":
            "I have read and agree to TERMS.md and will only use it on authorized targets",
        "阅读完整条款": "Read Full Terms", "退出": "Exit",
        "同意并继续": "Agree & Continue",
        "暴露面测绘工具 · v%s": "Internet Exposure Mapper · v%s",
        "许可证：Apache-2.0": "License: Apache-2.0",
        "仅限自有资产或已获明确书面授权的目标使用。":
            "Own assets or explicitly authorized targets only.",
        "默认被动优先；主动扫描会真实访问目标，请先确认授权。":
            "Passive-first by default; active scans touch targets — confirm authorization.",
        "条款：TERMS.md（使用条款与免责声明）":
            "Terms: TERMS.md (terms & disclaimer)",
        "关联源": "Pivot Sources", "打开 TERMS": "Open TERMS",
        "打开 GitHub": "Open GitHub",
        # —— Key 对话框 / 报告对话框 ——
        "显示明文": "Show", "保存": "Save", "取消": "Cancel",
        "（未配Key）": " (no key)",
        "选择要导出的报告格式": "Choose report formats",
        "可多选；每个格式的用途见括号说明":
            "Multiple allowed; see hints per format",
        "网页报告（HTML）—— 带资产关系图，适合交付、浏览器直接查看/打印":
            "HTML report — with asset graph, view/print in browser",
        "PDF 报告 —— 由 HTML 无头打印生成，适合邮件、存档、打印（需 Edge/Chrome）":
            "PDF report — headless-printed from HTML (needs Edge/Chrome)",
        "Word 报告（DOCX）—— 可编辑，适合二次编写、加公司抬头":
            "Word report (DOCX) — editable, for follow-up editing",
        "纯文本报告（TXT）—— 适合贴聊天工具、工单系统、邮件正文":
            "Plain text report (TXT) — for chat / ticket / email body",
        "Markdown 报告（MD）—— 纯文本带排版标记，适合 Git/文档系统":
            "Markdown report (MD) — for Git / doc systems",
        "资产台账（CSV）—— 适合 Excel 管理、筛选、交付客户":
            "Asset ledger (CSV) — for Excel filtering & delivery",
        "原始数据（JSON）—— 完整结构化数据，适合程序二次处理":
            "Raw data (JSON) — structured, for further processing",
        "提示：PDF 依赖本机 Edge/Chrome；没有浏览器时请选 HTML。":
            "PDF needs local Edge/Chrome; choose HTML if no browser.",
        "保存到": "Save to", "生成": "Generate",
        "人工改判：": "Override:",
        # —— 检查更新对话框 ——
        "检查更新 · CyberCensus": "Check Updates · CyberCensus",
        "// UPDATE  ·  检查更新": "// UPDATE",
        "当前版本：v%s": "Current: v%s",
        "正在检查新版本…": "Checking for updates…",
        "发行说明将显示在这里。": "Release notes will appear here.",
        "发现新版本 v%s（当前 v%s）": "New version v%s found (current v%s)",
        "发现新版本 v%s（请前往发行页下载）": "New version v%s found (download from the release page)",
        "✓ 已是最新版本（v%s）": "✓ Up to date (v%s)",
        "检查失败：网络不可达或源限流，稍后再试。": "Check failed: network unreachable or rate-limited. Try again later.",
        "🌐 前往发行页": "🌐 Release Page",
        "⬇ 下载 Win64 完整包": "⬇ Download Win64 Bundle",
        "📁 打开所在文件夹": "📁 Open Folder",
        "下载中 %.1f MB / %.1f MB": "Downloading %.1f MB / %.1f MB",
        "已下载 %.1f MB": "Downloaded %.1f MB",
        "已保存：%s": "Saved: %s",
        "镜像 %d 失败（%s），切换下一个…": "Mirror %d failed (%s), switching…",
        "下载失败：所有镜像均不可达，请前往发行页手动下载。":
            "Download failed: all mirrors unreachable. Please download from the release page.",
        "发现新版本 v%s：左侧「检查更新」可一键下载":
            "New version v%s available — use \"Check Updates\" in the sidebar",
        # —— 高级参数状态提示 / v0.20 ——
        "✓ 主动模式默认：敏感文件60+条 · UDP探测 · 端口TOP100 —— 高级参数可调整":
            "✓ Active mode defaults ON: 60+ sensitive-file rules · UDP probe · top-100 ports — tweak in Advanced",
        "复核模式：疑似资产HTTP复核；敏感文件/端口需主动模式":
            "Verify mode: HTTP re-check of suspects; sensitive files/ports need Active mode",
        "被动模式：零触碰目标；全部主动能力关闭":
            "Passive mode: zero touch; all active capabilities off",
        "标准模式：锚点探测建证据；端口/敏感文件/UDP 需主动模式":
            "Standard mode: anchor probing for evidence; ports/sensitive/UDP need Active mode",
        "IP段×%d": "IP range×%d",
        "退出确认 · CyberCensus": "Exit · CyberCensus",
        "%s仍在运行。\n\n是 = 最小化到后台继续运行（窗口隐藏，任务完成后进程自动退出）\n否 = 终止 %s 并退出程序\n取消 = 返回窗口":
            "%s still running.\n\nYes = minimize to background (window hides, process exits when done)\nNo = stop %s and quit\nCancel = back to window",
        "（已授权主动扫描时才探测 IP 段）": " (IP ranges are probed only in authorized active mode)",
        "筛选器模式（只分类清单，不扫描）": "Filter mode (classify list only, no scan)",
        "筛选器模式已上移至主界面模式卡「筛选器」":
            "Filter mode moved to the main-mode card \"Filter\"",
        "%d 秒前更新": "updated %ds ago",
        "⏸ 暂停": "⏸ Pause", "▶ 继续": "▶ Resume",
        "发现未完成任务": "Unfinished Task Found",
        "上次扫描中途停止，已保存断点。\n\n%s\n\n是否从断点继续？（选「否」则全新扫描）":
            "Last scan was stopped, checkpoint saved.\n\n%s\n\nResume from "
            "checkpoint? (No = fresh scan)",
        "从断点继续: %s": "Resuming: %s",
        "已暂停：正在运行的请求收尾后挂起，点「继续」原地接着跑。":
            "Paused: in-flight requests finish, then hang at gates. Click "
            "Resume to continue in place.",
        "已继续。": "Resumed.",
        "子域解析进度: %d/%d": "Subdomain resolve: %d/%d",
        "子域汇总 %d 个，逐个补解析（IP 只用于展示，不另发请求）":
            "Sum %d subdomains, resolving IPs (display only)",
        "敏感路径探测进度: %d/%d（每资产约 %d 条规则×60 字典分片）":
            "Sensitive-path probe: %d/%d (~%d rules +60 dict shard each)",
        "缺少资产清单": "Missing asset list",
        "筛选器模式需要先在「高级参数 → 资产范围文件」选择清单文件。":
            "Filter mode needs a list file first: Advanced → Scope file",
        "筛选完成": "Filter Done",
        "筛选完成：%s": "Filter done: %s",
        "筛选器模式：只分类清单，不扫描不触碰目标。":
            "Filter mode: classify the list only — no scanning, no target contact.",
        "筛选失败：%s": "Filter failed: %s",
    },
}
_LANG = "zh"


def tr(text):
    """取当前语言的界面文案；无翻译时回退原文。"""
    if _LANG == "zh":
        return text
    return I18N.get(_LANG, {}).get(text, text)


def set_lang(lang):
    global _LANG
    _LANG = lang if lang in I18N else "zh"


def _asset_path(*parts):
    base = getattr(sys, "_MEIPASS", "") if getattr(sys, "frozen", False) else BASE_DIR
    return os.path.join(base, *parts)
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
TERMS_URL = "https://github.com/Zerdon-me/CyberCensus/blob/main/TERMS.md"
TERMS_PATH = os.path.join(BASE_DIR, "TERMS.md")
TERMS_ACCEPTED = os.path.join(BASE_DIR, ".terms_accepted")

# 界面模式选项 -> 流水线模式
MODE_MAP = {"被动": "passive", "标准": "standard", "复核": "verify",
            "主动": "active", "筛选器": "scope", "定向": "targeted",
            "自定义": "custom", "内网": "intranet"}
MODE_ORDER = ["被动", "标准", "复核", "主动", "筛选器", "定向", "自定义"]


def _mode_labels():
    """当前语言下的模式标签（内部逻辑仍用中文 key）。"""
    return [(k, tr(k)) for k in MODE_ORDER]
MODE_HINTS = {
    "被动": "不向目标发送任何请求；仅 subfinder 属于纯被动外部工具",
    "标准": "只探测主域名建立锚点，httpx / wafw00f 参与",
    "复核": "对疑似资产补一次 HTTP 复核（会触碰目标）",
    "主动": "端口扫描 + Web 指纹 + 敏感路径 + nuclei（需授权）",
    "筛选器": "提供资产清单 → 自动判定每条是否属于目标（零触碰）；判定基准取上方目标输入",
    "定向": "只测上方输入的 IP/域名（端口+Web+敏感路径），不做子域名/资产发现——范围已由客户提供",
    "自定义": "逐项勾选要跑的功能（不勾的不跑）；只勾测试类=只测给定范围资产",
    "内网": "断网环境专用：本机网卡网段自动探测 + 存活/服务/域控识别 + NetBIOS/PTR/内网DNS主机名——全程不访问外网",
}

# 自定义模式：全部功能点勾选项（与引擎 PHASE_LABELS 同名一一对应）
PHASE_ITEMS = [
    # 资产发现类（会扩张范围）
    ("bootstrap",  "输入名称→找官网域名"),
    ("keyword",    "搜索引擎找内容线索"),
    ("passive",    "子域名挖掘（被动，不碰目标）"),
    ("pivots",     "统计ID/令牌反查资产"),
    ("related",    "证书组织名反查资产"),
    ("ip_neighbors", "同IP旁站反查"),
    ("risk_hints", "搜索引擎找后台/泄露"),
    ("weixin",     "公众号文章挖域名"),
    ("apps",       "应用商店找APP"),
    ("providers",  "测绘平台查资产(FOFA/鹰图等)"),
    ("wayback",    "历史URL归档(Wayback)"),
    ("asn",        "ASN网段资产"),
    # 测试执行类（只碰已知资产）
    ("ext",        "外部工具联动(subfinder子域名等)"),
    ("active3",    "端口扫描"),
    ("verify",     "疑似资产存活复核"),
    ("probe3",     "HTTP存活探测"),
    ("sensitive",  "敏感文件探测(.git/.env/备份)"),
    ("paths",      "robots/sitemap路径采集"),
    ("packages",   "APP包提域名(本地文件)"),
    ("js",         "JS文件挖接口/密钥"),
]
PHASE_DISCOVERY = {k for k, _ in PHASE_ITEMS[:12]}
# 模式视觉标识：(英文代号, 主色, 悬停色, 一句话说明, 卡片能力标签)
# 主色 = 信号色：模式语义（被动=安全青 / 标准=行动蓝 / 复核=等待琥珀 / 主动=警示红 / 筛选器=紫）
MODE_META = {
    "被动": ("PASSIVE", "#2ee6d6", "#5ff0e4", "零触碰 · 纯第三方数据",
             ["零触碰", "subfinder", "8 被动源"]),
    "标准": ("STANDARD", "#4d9fff", "#7db8ff", "锚点探测 · 默认模式",
             ["锚点探测", "httpx", "wafw00f"]),
    "复核": ("VERIFY", "#f5c451", "#ffd97a", "疑似资产存活复核",
             ["存活复核", "httpx", "WAF"]),
    "主动": ("ACTIVE", "#ff7b72", "#ffa198", "端口扫描 + 敏感路径 + nuclei",
             ["端口扫描", "敏感路径", "nuclei"]),
    "筛选器": ("SCOPE", "#b48cff", "#cda9ff", "资产清单归属分类 · 不扫描",
               ["清单分类", "零触碰", "CSV 输出"]),
    "定向": ("TARGETED", "#ffb86c", "#ffcf95", "只测给定资产 · 端口+敏感路径",
             ["范围直扫", "端口扫描", "敏感路径"]),
    "自定义": ("CUSTOM", "#56d364", "#7ee787", "功能点逐项勾选 · 自己拼流水线",
               ["逐项勾选", "自由组合", "高级玩家"]),
    "内网": ("INTRANET", "#b48cff", "#cda9ff", "内网离线资产发现 · 零外网",
             ["存活扫描", "服务识别", "域控发现"]),
}
# 能力矩阵：模式 -> [(能力, 是否启用), ...]
MODE_CAPS = {
    "被动": [("被动源", True), ("subfinder", True), ("httpx", False),
             ("wafw00f", False), ("端口扫描", False), ("nuclei", False)],
    "标准": [("被动源", True), ("subfinder", True), ("httpx", True),
             ("wafw00f", True), ("端口扫描", False), ("nuclei", False)],
    "复核": [("被动源", True), ("subfinder", True), ("httpx", True),
             ("wafw00f", True), ("端口扫描", False), ("nuclei", False)],
    "主动": [("被动源", True), ("subfinder", True), ("httpx", True),
             ("wafw00f", True), ("端口扫描", True), ("nuclei", True)],
    "筛选器": [("被动源", False), ("subfinder", False), ("httpx", False),
               ("wafw00f", False), ("端口扫描", False), ("nuclei", False)],
    "定向": [("被动源", False), ("subfinder", False), ("httpx", True),
             ("wafw00f", True), ("端口扫描", True), ("nuclei", False)],
    "自定义": [("被动源", True), ("subfinder", True), ("httpx", True),
               ("wafw00f", True), ("端口扫描", True), ("nuclei", True)],
    "内网": [("被动源", False), ("subfinder", False), ("httpx", False),
             ("wafw00f", False), ("端口扫描", True), ("nuclei", False)],
}

PLATFORM_LABELS = [
    ("fofa", "FOFA"),
    ("zerozone", "0.zone 零零信安"),
    ("hunter", "鹰图 Hunter"),
    ("daydaymap", "DayDayMap"),
    ("zoomeye", "ZoomEye 知道创宇"),
    ("quake", "360 Quake"),
    ("shodan", "Shodan"),
    ("censys", "Censys"),
]

# ---- 视觉系统「晴简 Clear」：简约风，昼白默认 / 夜黑可选 ----
ACCENT = "#0d6e8c"        # 品牌钢青（昼白）
ACCENT_HOVER = "#0f85a8"
ACCENT_DIM = "#0a566e"
RED = "#c2453a"
RED_HOVER = "#d95c50"
GREEN = "#2f8a5b"
ORANGE = "#b97f1f"
GRAY = "#6b7684"          # 次要文字
TEXT = "#1c2733"          # 主文字
BG = "#f6f7f8"            # 窗口底色（昼白）
PANEL = "#eef0f2"         # 侧栏
CARD = "#ffffff"          # 卡片
CARD_HI = "#f0f6f8"       # 悬停/选中卡片
STROKE = "#e1e4e8"        # 描边（细淡线）
STROKE_HI = "#b9c1c9"     # 悬停描边
HEADER_BG = "#ffffff"     # 头栏
MONO = "Consolas"         # 等宽字体（Windows 自带）

LOG_PALETTE = {
    "dark": {"hdr": "#0f85a8", "good": "#2f8a5b", "warn": "#b97f1f", "norm": "#3d4d5c"},
}

# 默认主题 token（昼白）；切换主题时 apply_theme() 会整体覆盖这些名字
TREE_BG = "#ffffff"
TREE_FG = "#1c2733"
TREE_HEAD = "#eef0f2"
TREE_SEL = "#dceef4"
LOG_NORM = "#3d4d5c"
ON_ACCENT = "#ffffff"      # 放在品牌色（ACCENT）上的文字颜色，随主题切换
SIGNAL = "#0d6e8c"         # 选中项左侧信号线颜色

# ---------------------------------------------------------------------------
# 主题系统「晴简 Clear」（简约风大改版）
#
# 与科技风（旧版）的区别：
#   · 大留白 + 细淡分隔线，去掉满屏描边和霓虹感
#   · 昼白默认（白天办公舒适自然），夜黑一键切换（夜间作战）
#   · 强调色降饱和为钢青，只用于信号（状态/进度/选中），不铺大面积
# ---------------------------------------------------------------------------
THEMES = {
    "昼白": {
        "LOGO": "logo.png",          # 浅色主题用浅底 logo
        "ACCENT": "#0d6e8c", "ACCENT_HOVER": "#0f85a8", "ACCENT_DIM": "#0a566e",
        "RED": "#c2453a", "RED_HOVER": "#d95c50",
        "GREEN": "#2f8a5b", "ORANGE": "#b97f1f",
        "GRAY": "#6b7684", "TEXT": "#1c2733",
        "BG": "#f6f7f8", "PANEL": "#eef0f2",
        "CARD": "#ffffff", "CARD_HI": "#f0f6f8",
        "STROKE": "#e1e4e8", "STROKE_HI": "#b9c1c9",
        "HEADER_BG": "#ffffff",
        "TREE_BG": "#ffffff", "TREE_FG": "#1c2733", "TREE_HEAD": "#eef0f2",
        "TREE_SEL": "#dceef4", "LOG_NORM": "#3d4d5c",
        "ON_ACCENT": "#ffffff",
        "SIGNAL": "#0d6e8c",
        "TITLEBAR": True,
    },
    "夜黑": {
        "LOGO": "logo-dark.png",     # 深色主题用深底 logo（避免白色方块突兀）
        "ACCENT": "#39b8d8", "ACCENT_HOVER": "#63cbe5", "ACCENT_DIM": "#1f7f99",
        "RED": "#ef8a80", "RED_HOVER": "#ffa198",
        "GREEN": "#63c98c", "ORANGE": "#e0b055",
        "GRAY": "#8a97a5", "TEXT": "#dde5ec",
        "BG": "#111417", "PANEL": "#14181c",
        "CARD": "#181d22", "CARD_HI": "#1f262d",
        "STROKE": "#242b32", "STROKE_HI": "#39434c",
        "HEADER_BG": "#111417",
        "TREE_BG": "#14181c", "TREE_FG": "#dde5ec", "TREE_HEAD": "#181d22",
        "TREE_SEL": "#1d3a46", "LOG_NORM": "#a8b6c2",
        "ON_ACCENT": "#04222b",
        "SIGNAL": "#39b8d8",
        "TITLEBAR": False,
    },
}


def apply_theme(name):
    """把主题 token 写进模块级常量；布局代码引用这些名字，无需改动。"""
    t = THEMES.get(name) or THEMES["昼白"]
    g = sys.modules[__name__]
    for key, val in t.items():
        setattr(g, key, val)
    return t


# ---------------------------------------------------------------------------
# 纯辅助函数（不依赖窗口，便于单元测试）——实现已下沉到 cybercensus 共享核心
# ---------------------------------------------------------------------------
parse_targets = cybercensus.parse_targets
build_args = cybercensus.build_args


def _to_int(s, default):
    try:
        return int(str(s).strip())
    except Exception:
        return default


def asset_rows(eng, max_evidence=2):
    """从引擎结果提取表格行：[(分类, 主机, IP, 端口, 标题, 敏感发现, 归属说明, 云, tag), ...]。

    按 确认 → 疑似 → 存疑 排序；归属说明用白话证据（截断到 max_evidence 条）。
    纯函数，供界面表格与单元测试共用。
    """
    order = {"确认": 0, "疑似": 1, "存疑": 2}
    tag_map = {"确认": "confirmed", "疑似": "suspect", "存疑": "unknown"}
    rows = []
    for a in eng.assets.values():
        plain = cybercensus.plain_evidence(a.evidence, max_items=max_evidence) or "—"
        findings = "、".join(sorted(f.split("|", 1)[-1] for f in a.findings))
        rows.append((
            a.confidence, a.host or a.ip or "", a.ip or "", str(a.port or ""),
            a.title or "", findings, plain,
            getattr(a, "cloud", "") or "", tag_map.get(a.confidence, "unknown"),
        ))
    rows.sort(key=lambda r: (order.get(r[0], 3), r[1], r[3]))
    return rows


# ---------------------------------------------------------------------------
# 主窗口
# ---------------------------------------------------------------------------
class App(ctk.CTk):
    def _set_scaling(self, new_widget_scaling, new_window_scaling):
        """覆盖 CTk 默认实现：只更新缩放系数（各控件自行重绘），
        不按旧尺寸回设窗口 geometry —— 否则会和响应式缩放/用户手动
        缩放互相打架（窗口跳回旧大小、越缩越大）。"""
        from customtkinter.windows.widgets.scaling.scaling_base_class import (
            CTkScalingBaseClass)
        CTkScalingBaseClass._set_scaling(self, new_widget_scaling,
                                         new_window_scaling)

    def __init__(self):
        super().__init__()
        # 外观模式跟随默认主题（昼白=light）：set_appearance_mode 同时控制
        # Windows 标题栏深浅，写死 "dark" 会让首次打开出现"黑框白界面"，
        # 要用户点一次主题切换才纠正——所以在恢复主题文件之前先按昼白初始化
        ctk.set_appearance_mode("light")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        # 任务栏图标必须走 iconbitmap：CustomTkinter 在窗口显示后会用**它的
        # 默认蓝图标**覆盖 iconphoto 设置的图标（只在 iconbitmap 被显式调用过
        # 时才跳过覆盖）——这就是任务栏图标"变回默认"的根因
        try:
            ico = _asset_path("docs", "logo.ico")
            if os.path.isfile(ico):
                self.iconbitmap(ico)
            else:
                png = _asset_path("docs", "logo.png")
                self._icon_img = PhotoImage(file=png)
                self.iconphoto(True, self._icon_img)
        except Exception:
            pass
        # 窗口尺寸固定策略：**每次 80% 屏幅居中**，不再恢复上次尺寸——
        # "上次怎么关这次怎么开"导致全屏/小窗随机（用户实测反馈：很乱）。
        # 响应式缩放保证 80% 窗口下全部功能可见。
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        # 真自适应：小屏（1366x768）也能完整放下——上限 88%/84%，
        # 下限只保内容最小可用，不再 1160x780 硬抬
        w = max(900, min(int(sw * 0.88), sw - 40))
        h = max(640, min(int(sh * 0.84), sh - 80))
        self.geometry("%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2),
                                       max(0, (sh - h) // 2 - 12)))
        self.minsize(min(880, self.winfo_screenwidth() - 24),
                     min(600, self.winfo_screenheight() - 60))
        self._ui_scale = 1.0
        self.configure(fg_color=BG)
        self.bind("<Configure>", self._save_geometry)

        # 字体阶梯（等宽字体营造终端/仪表盘观感）
        self.f_brand = ctk.CTkFont(family=MONO, size=21, weight="bold")
        self.f_mono = ctk.CTkFont(family=MONO, size=12)
        self.f_mono_sm = ctk.CTkFont(family=MONO, size=10)
        self.f_title = ctk.CTkFont(size=13, weight="bold")
        self.f_body = ctk.CTkFont(size=12)
        self._mode = "标准"

        self._queue = queue.Queue()
        self._worker = None
        self._stop_flag = threading.Event()
        self._last_out_dir = None
        self._last_md_path = None
        self._last_html_path = None
        self._last_engine = None
        self._scan_start = 0.0
        self._eta = None
        self._auto_timer = None
        self._last_watch = 0
        self._checked = set()       # 勾选的资产 key: "host|port"
        self._sort_col = None
        self._sort_rev = False
        self._prog_samples = []      # [(time, pct), ...] 用于按最近速率估算
        self._eta_samples = []       # 最近的原始 ETA，取中位数抗抖动
        self._last_prog_time = 0.0
        self._prog_stage = ""
        self._log_lines = []         # 日志缓冲（主题/语言重建 UI 后重放）
        self._asset_filter = None
        self._asset_by_iid = {}
        self._ui_building = False    # 重建 UI 时禁止 _save_geometry 写文件

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Control-Return>", lambda e: self._on_start())
        self.after(100, self._poll)
        self.after(2000, self._tick_eta)
        self.after(3000, self._cruise_poll)
        self.after(250, self._check_terms)
        self.after(5000, self._silent_update_check)
        # 恢复上次选择的主题与语言（.ui_theme / .ui_lang）；即时重建生效
        try:
            with open(os.path.join(BASE_DIR, ".ui_lang"), "r",
                      encoding="utf-8") as fh:
                saved_lang = fh.read().strip()
            if saved_lang in ("zh", "en"):
                set_lang(saved_lang)
        except Exception:
            pass
        try:
            with open(os.path.join(BASE_DIR, ".ui_theme"), "r",
                      encoding="utf-8") as fh:
                saved = fh.read().strip()
            if saved in THEMES:
                self._theme_name = saved
                apply_theme(saved)
        except Exception:
            self._theme_name = "昼白"
        # 外观模式与标题栏深浅**统一按恢复后的主题**设置一次——
        # 覆盖 __init__ 里的昼白默认，夜黑用户重启后标题栏保持深色，
        # 昼白用户首次打开不再是"黑框白界面"
        try:
            ctk.set_appearance_mode(
                "dark" if not THEMES[self._theme_name].get("TITLEBAR", True)
                else "light")
            self._set_dark_titlebar(
                not THEMES[self._theme_name].get("TITLEBAR", True))
        except Exception:
            pass
        self._rebuild_ui()

    # ------------------------------------------------------------------
    # UI 构建 / 重建（主题与语言即时切换的基础）
    # ------------------------------------------------------------------
    def _build_ui(self):
        self._build_header()
        self._build_sidebar()
        self._build_main()
        self._build_advanced_dialog()
        self._refresh_platforms()
        self._select_mode(self._mode, initial=True)
        self._render_assets()
        self._cruise_reload()

    def _rebuild_ui(self):
        """销毁并重建全部界面控件（主题 / 语言切换即时生效）。

        保留：扫描结果（engine）、勾选、筛选、日志、目标与高级参数输入。
        """
        if getattr(self, "_worker", None) and self._worker.is_alive():
            return          # 扫描中不重建，避免状态错乱；结束后再切换
        # 快照可保留的输入
        snap = {}
        try:
            snap = {
                "target": self.var_target.get(),
                "out": self.var_out.get(),
                "webhook": self.var_webhook.get(),
                "watch": self.var_watch.get(),
                "ports": self.var_ports.get(),
                "top": self.cmb_top.get(),
                "threads": self.cmb_threads.get(),
                "pages": self.cmb_pages.get(),
                "scope_file": self.var_scope_file.get(),
                "keep": self.var_keep.get(),
                "udp": self.var_udp.get(),
                "log": list(self._log_lines),
                "tab": self.tabview.get(),
            }
        except Exception:
            snap = {}
        self._ui_building = True
        try:
            for w in self.winfo_children():
                try:
                    w.destroy()
                except Exception:
                    pass
            # 窗口本体底色必须跟主题一起换：主区 transparent 框架透出的就是
            # 窗口底色，不重设的话夜黑下会残留一块昼白浅色背景
            try:
                self.configure(fg_color=BG)
            except Exception:
                pass
            self._build_ui()
            # 恢复输入
            try:
                self.var_target.set(snap.get("target", ""))
                self.var_out.set(snap.get("out", "cybercensus_out"))
                self.var_webhook.set(snap.get("webhook", ""))
                self.var_watch.set(snap.get("watch", "0"))
                self.var_ports.set(snap.get("ports", ""))
                self.cmb_top.set(snap.get("top", "0"))
                self.cmb_threads.set(snap.get("threads", "20"))
                self.cmb_pages.set(snap.get("pages", "1"))
                self.var_scope_file.set(snap.get("scope_file", ""))
                self.var_keep.set(snap.get("keep", "0"))
                try:
                    self.var_udp.set(bool(snap.get("udp", False)))
                except Exception:
                    pass
            except Exception:
                pass
            # 重放日志
            self._log_lines = list(snap.get("log") or [])
            self.txt_log.configure(state="normal")
            self.txt_log.delete("1.0", "end")
            for msg, level in self._log_lines:
                tag = {"#": "hdr", "+": "good", "!": "warn"}.get(level, "norm")
                try:
                    self.txt_log.insert("end", "[%s] %s\n" % (level, msg), tag)
                except Exception:
                    self.txt_log.insert("end", "[%s] %s\n" % (level, msg))
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")
            try:
                self.tabview.set(snap.get("tab") or tr("运行日志"))
            except Exception:
                pass
            self._set_dark_titlebar(not THEMES.get(getattr(self, "_theme_name",
                                                            "昼白"), {}).get("TITLEBAR", True))
        finally:
            self._ui_building = False
            # 重建后主动触发一次自适应缩放（窗口尺寸没变时 Configure 不会再触发）
            try:
                self.after(150, lambda: self._apply_responsive(
                    self.winfo_width()))
            except Exception:
                pass

    def _silent_update_check(self):
        """启动后静默查一次新版本：有新版才提示（网络失败无声）。"""
        def job():
            rel = cybercensus.fetch_latest_release(timeout=10)
            if not rel:
                return
            try:
                if cybercensus.compare_versions(
                        rel["version"], cybercensus.__version__) > 0:
                    self._queue.put((
                        "log",
                        tr("发现新版本 v%s：左侧「检查更新」可一键下载")
                        % rel["version"], "+"))
            except Exception:
                pass
        threading.Thread(target=job, daemon=True).start()

    def _set_dark_titlebar(self, dark):
        """Windows 标题栏跟随主题：夜黑=深色标题栏，昼白=浅色（DWM）。"""
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            val = ctypes.c_int(1 if dark else 0)
            for attr in (20, 19):       # DWMWA_USE_IMMERSIVE_DARK_MODE
                if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                        hwnd, attr, ctypes.byref(val), 4) == 0:
                    break
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 品牌头栏（横贯顶部）
    # ------------------------------------------------------------------
    def _build_header(self):
        bar = ctk.CTkFrame(self, corner_radius=0, fg_color=HEADER_BG)
        self._header = bar
        bar.grid(row=0, column=0, columnspan=2, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)

        # 头栏 logo：跟随主题（昼白=浅底版 / 夜黑=深底版），与 exe 图标同一设计
        try:
            from PIL import Image as _PILImage
            logo_file = THEMES.get(getattr(self, "_theme_name", "昼白"),
                                   THEMES["昼白"]).get("LOGO", "logo.png")
            _img = _PILImage.open(_asset_path("docs", logo_file)).resize((56, 56))
            self._hdr_logo = ctk.CTkImage(light_image=_img, dark_image=_img,
                                          size=(56, 56))
            lbl_logo = ctk.CTkLabel(bar, image=self._hdr_logo, text="")
        except Exception:
            lbl_logo = ctk.CTkLabel(bar, text="◈",
                                    font=ctk.CTkFont(family=MONO, size=28,
                                                     weight="bold"),
                                    text_color=ACCENT)
        lbl_logo.grid(row=0, column=0, rowspan=2, padx=(18, 10), pady=(8, 6))
        ctk.CTkLabel(bar, text="CYBERCENSUS", font=self.f_brand, text_color=TEXT
                     ).grid(row=0, column=1, sticky="sw", pady=(12, 0))
        ctk.CTkLabel(bar, text=tr("暴露面测绘  //  ATTACK SURFACE INTELLIGENCE"),
                     text_color=GRAY, font=self.f_mono_sm
                     ).grid(row=1, column=1, sticky="nw", pady=(0, 12))

        ctk.CTkLabel(bar, text=" V%s " % cybercensus.__version__,
                     font=self.f_mono_sm, text_color=ACCENT,
                     fg_color=CARD_HI, corner_radius=4, height=20, padx=6
                     ).grid(row=0, column=2, rowspan=2, padx=(0, 12))

        self.lbl_mode_tag = ctk.CTkLabel(
            bar, text="STANDARD", font=ctk.CTkFont(family=MONO, size=11, weight="bold"),
            text_color=ACCENT, fg_color=CARD, corner_radius=6, height=24, padx=12,
            border_width=1, border_color=STROKE)
        self.lbl_mode_tag.grid(row=0, column=3, rowspan=2, padx=(0, 10))

        # 状态胶囊
        self.var_status = ctk.StringVar(value=tr("● 就绪"))
        self.lbl_status = ctk.CTkLabel(
            bar, textvariable=self.var_status, font=ctk.CTkFont(size=12, weight="bold"),
            text_color=GRAY, fg_color=CARD, corner_radius=12, padx=14, height=26,
            border_width=1, border_color=STROKE)
        self.lbl_status.grid(row=0, column=4, rowspan=2, padx=(0, 24))

        # 底部品牌色细线
        ctk.CTkFrame(bar, height=1, fg_color="#123b4a"
                     ).grid(row=2, column=0, columnspan=5, sticky="ew")

    def _save_geometry(self, event):
        """窗口尺寸变化：只做响应式缩放（尺寸不再持久化——每次固定 80%
        屏幅居中打开，行为统一，不再随机恢复上次的全屏/小窗）。"""
        if event.widget is not self or getattr(self, "_ui_building", False):
            return
        self._apply_responsive(event.width)

    def _apply_responsive(self, width=None):
        """按「内容实际需要宽度 / 窗口宽度」收敛缩放：不管 DPI、分辨率、
        主题语言，窗口小→自动收紧到刚好全部塞下；窗口大→恢复原比例。

        注意：ctk.set_widget_scaling 内部会按它记录的旧窗口尺寸强制回设
        geometry（ctk_tk._set_scaling），必须立即改回用户当前尺寸，否则
        窗口会跳回旧大小、与用户的手动缩放打架。
        """
        if getattr(self, "_rs_busy", False):
            return
        try:
            self.update_idletasks()
        except Exception:
            pass
        if width is None:
            width = self.winfo_width()
        # 基准 = 缩放 1.0 时内容请求宽度（首次测量，只记一次）
        if getattr(self, "_content_base", None) is None:
            try:
                req = self.winfo_reqwidth()
            except Exception:
                req = 0
            self._content_base = max(req, 1180)
        base = self._content_base
        if width < 100 or base <= 0:
            return
        factor = max(0.55, min(1.0, (width - 24) / float(base)))
        if abs(factor - getattr(self, "_ui_scale", 1.0)) < 0.04:
            return
        self._rs_busy = True
        self._ui_scale = factor
        try:
            w = max(200, self.winfo_width())
            h = max(200, self.winfo_height())
            ctk.set_widget_scaling(factor)
            # 夺回窗口尺寸：CTk 刚把它按旧尺寸重设了一遍
            try:
                self._current_width = w
                self._current_height = h
                tkinter.Tk.geometry(self, "%dx%d" % (w, h))
            except Exception:
                pass
        except Exception:
            pass
        # 侧栏宽度与表格列宽按比例收紧
        try:
            self._sidebar.configure(width=int(268 * factor))
        except Exception:
            pass
        try:
            for col, b in getattr(self, "_tree_col_base", {}).items():
                self.tree.column(col, width=max(40, int(b * factor)))
        except Exception:
            pass
        # 防抖：缩放引发的 Configure 风暴期间不再响应
        self.after(500, lambda: setattr(self, "_rs_busy", False))

    def _set_status(self, text, color):
        self.var_status.set(text)
        self.lbl_status.configure(text_color=color)

    # ------------------------------------------------------------------
    # 侧边栏（紧凑分区：分区徽标 + 无框卡片，降低视觉噪音）
    # ------------------------------------------------------------------
    def _section(self, parent, text):
        ctk.CTkLabel(parent, text=text, font=self.f_mono_sm, text_color=GRAY,
                     anchor="w").pack(fill="x", padx=18, pady=(14, 6))

    def _build_sidebar(self):
        # 可滚动侧栏：窗口高度不够时鼠标悬停滚轮即可上下滑动，内容不再被截断
        sb = ctk.CTkScrollableFrame(
            self, width=268, corner_radius=0, fg_color=PANEL,
            scrollbar_fg_color=PANEL,
            scrollbar_button_color=STROKE,
            scrollbar_button_hover_color=ACCENT)
        sb.grid(row=1, column=0, sticky="nsw")
        self._sidebar = sb

        # ---- 平台卡片 ----
        self._section(sb, tr("// 01  PLATFORMS  ·  测绘平台"))
        card = ctk.CTkFrame(sb, corner_radius=10, fg_color=CARD,
                            border_width=1, border_color=STROKE)
        card.pack(fill="x", padx=14)
        self.sw_platforms = {}
        self.var_platforms = {}
        for name, label in PLATFORM_LABELS:
            var = ctk.BooleanVar(value=True)
            sw = ctk.CTkSwitch(card, text=tr(label), variable=var, onvalue=True,
                               offvalue=False, font=self.f_body,
                               progress_color=ACCENT, button_color=ACCENT)
            sw.pack(anchor="w", padx=14, pady=5)
            self.sw_platforms[name] = sw
            self.var_platforms[name] = var
        ctk.CTkLabel(card, text=tr("● 未配 Key 也可运行：8 个本地被动源"),
                     text_color=GREEN, font=self.f_mono_sm
                     ).pack(anchor="w", padx=14, pady=(6, 12))

        # ---- 本机外部引擎（状态面板）----
        self._section(sb, tr("// 02  ENGINES  ·  增强引擎（本机安装）"))
        card3 = ctk.CTkFrame(sb, corner_radius=10, fg_color=CARD,
                             border_width=1, border_color=STROKE)
        card3.pack(fill="x", padx=14)
        self._engine_rows = {}
        for name in ("subfinder", "httpx", "wafw00f", "nuclei"):
            row = ctk.CTkFrame(card3, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=2)
            dot = ctk.CTkLabel(row, text="○", font=self.f_mono_sm,
                               text_color="#3d5064")
            dot.pack(side="left")
            nm = ctk.CTkLabel(row, text=name, font=self.f_mono,
                              text_color=GRAY)
            nm.pack(side="left", padx=(7, 0))
            st = ctk.CTkLabel(row, text="MISSING", font=self.f_mono_sm,
                              text_color="#3d5064")
            st.pack(side="right")
            self._engine_rows[name] = (dot, nm, st)
        self._refresh_engine_rows()
        ctk.CTkLabel(card3, text=tr("未安装的引擎自动跳过（纯被动仅 subfinder）"),
                     text_color=GRAY, font=self.f_mono_sm, wraplength=220,
                     justify="left").pack(anchor="w", padx=14, pady=(6, 4))
        self.btn_update_tools = ctk.CTkButton(
            card3, text="⟳  " + tr("检查 / 更新增强引擎"), height=30, corner_radius=7,
            fg_color="transparent", border_width=1, border_color=STROKE,
            hover_color=CARD_HI, text_color=ACCENT, font=self.f_mono_sm,
            command=self._open_engine_updater)
        self.btn_update_tools.pack(fill="x", padx=12, pady=(0, 12))

        # ---- 操作 ----
        self._section(sb, tr("// 03  CONFIG  ·  配置"))
        card2 = ctk.CTkFrame(sb, corner_radius=10, fg_color=CARD,
                             border_width=1, border_color=STROKE)
        card2.pack(fill="x", padx=14)
        ctk.CTkButton(card2, text="⚙  " + tr("配置平台 Key…"), command=self._open_key_dialog,
                      height=34, corner_radius=8, fg_color="transparent",
                      border_width=1, border_color=STROKE, hover_color=CARD_HI,
                      text_color=TEXT, font=self.f_body
                      ).pack(fill="x", padx=12, pady=(12, 6))
        ctk.CTkButton(card2, text="⟳  " + tr("检查更新"),
                      command=self._open_update_check,
                      height=34, corner_radius=8, fg_color="transparent",
                      border_width=1, border_color=STROKE, hover_color=CARD_HI,
                      text_color=ACCENT, font=self.f_body
                      ).pack(fill="x", padx=12, pady=(0, 6))
        ctk.CTkButton(card2, text="ⓘ  " + tr("关于 / 使用条款"), command=self._open_about,
                      height=30, corner_radius=8, fg_color="transparent",
                      border_width=1, border_color=STROKE, hover_color=CARD_HI,
                      text_color=GRAY, font=self.f_mono_sm
                      ).pack(fill="x", padx=12, pady=(0, 12))

        # ---- 底部图例 ----
        legend = ctk.CTkFrame(sb, fg_color="transparent")
        legend.pack(side="bottom", fill="x", padx=18, pady=14)
        # 主题切换（昼白 / 夜黑）+ 语言切换（中文 / English）
        ctk.CTkLabel(legend, text=tr("// THEME  ·  主题"), font=self.f_mono_sm,
                     text_color=GRAY, anchor="w").pack(fill="x")
        self.seg_theme = ctk.CTkSegmentedButton(
            legend, values=list(THEMES.keys()), command=self._on_theme_change,
            font=self.f_mono_sm, selected_color=ACCENT,
            selected_hover_color=ACCENT_HOVER, unselected_color=CARD,
            unselected_hover_color=CARD_HI, text_color=TEXT)
        self.seg_theme.set("昼白")
        self.seg_theme.pack(fill="x", pady=(4, 10))
        try:
            with open(os.path.join(BASE_DIR, ".ui_theme"), "r",
                      encoding="utf-8") as fh:
                saved = fh.read().strip()
            if saved in THEMES:
                self.seg_theme.set(saved)
        except Exception:
            pass
        # 语言切换（中文 / English）
        ctk.CTkLabel(legend, text=tr("// LANGUAGE  ·  语言"), font=self.f_mono_sm,
                     text_color=GRAY, anchor="w").pack(fill="x")
        self.seg_lang = ctk.CTkSegmentedButton(
            legend, values=["中文", "English"], command=self._on_lang_change,
            font=self.f_mono_sm, selected_color=ACCENT,
            selected_hover_color=ACCENT_HOVER, unselected_color=CARD,
            unselected_hover_color=CARD_HI, text_color=TEXT)
        self.seg_lang.set("中文")
        self.seg_lang.pack(fill="x", pady=(4, 10))
        try:
            with open(os.path.join(BASE_DIR, ".ui_lang"), "r",
                      encoding="utf-8") as fh:
                saved_lang = fh.read().strip()
            if saved_lang in ("zh", "en"):
                set_lang(saved_lang)
                self.seg_lang.set("English" if saved_lang == "en" else "中文")
        except Exception:
            pass
        ctk.CTkLabel(legend, text="// EVIDENCE GRADE", font=self.f_mono_sm,
                     text_color=GRAY, anchor="w").pack(fill="x")
        for color, label in ((GREEN, tr("确认 · 强证据 ≥1")),
                             (ORANGE, tr("疑似 · 较强证据 ≥2")),
                             (GRAY, tr("剔除 · 证据不足"))):
            ctk.CTkLabel(legend, text="● " + label, font=self.f_mono_sm,
                         text_color=color, anchor="w").pack(fill="x", pady=1)
        ctk.CTkLabel(legend, text="PASSIVE-FIRST · A/B/C GRADING",
                     font=self.f_mono_sm, text_color="#3d5064",
                     anchor="w").pack(fill="x", pady=(8, 0))

    # ------------------------------------------------------------------
    # 主工作区
    # ------------------------------------------------------------------
    def _on_theme_change(self, name):
        """切主题：立即重建 UI（输入/结果/日志全保留）。"""
        try:
            with open(os.path.join(BASE_DIR, ".ui_theme"), "w",
                      encoding="utf-8") as fh:
                fh.write(name)
        except Exception:
            pass
        self._theme_name = name
        apply_theme(name)
        try:
            ctk.set_appearance_mode("dark" if not THEMES[name]["TITLEBAR"]
                                    else "light")
        except Exception:
            pass
        self._rebuild_ui()

    def _on_lang_change(self, label):
        """切语言：立即重建 UI，所有文案即时切换。"""
        lang = "en" if label == "English" else "zh"
        try:
            with open(os.path.join(BASE_DIR, ".ui_lang"), "w",
                      encoding="utf-8") as fh:
                fh.write(lang)
        except Exception:
            pass
        set_lang(lang)
        self._rebuild_ui()

    def _refresh_engine_rows(self):
        try:
            avail = set(cybercensus.ext_available())
        except Exception:
            avail = set()
        for name, (dot, nm, st) in getattr(self, "_engine_rows", {}).items():
            on = name in avail
            dot.configure(text="●" if on else "○",
                          text_color=GREEN if on else "#3d5064")
            nm.configure(text_color=TEXT if on else GRAY)
            st.configure(text="READY" if on else "MISSING",
                         text_color=GREEN if on else "#3d5064")

    # ------------------------------------------------------------------
    # 增强引擎检查 / 更新
    # ------------------------------------------------------------------
    def _open_engine_updater(self):
        if self._worker and self._worker.is_alive():
            messagebox.showwarning("正在扫描", "扫描进行中，结束后再更新引擎。")
            return
        win = ctk.CTkToplevel(self)
        win.title("增强引擎 · 检查 / 更新")
        win.geometry("780x580")
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.transient(self)
        win.after(300, lambda: win.grab_set())
        ctk.CTkLabel(win, text=tr("// ENGINE UPDATE  ·  官方 Release 自动升级"),
                     font=self.f_mono, text_color=ACCENT).pack(
                         anchor="w", padx=18, pady=(14, 2))
        ctk.CTkLabel(
            win, text=tr("subfinder / httpx / nuclei 来自 ProjectDiscovery 官方；"
                      "wafw00f 随发布包更新。下载失败会自动尝试镜像。"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w",
            wraplength=730, justify="left").pack(anchor="w", padx=18)
        txt = ctk.CTkTextbox(win, fg_color=TREE_BG, text_color=TEXT,
                             font=self.f_mono_sm, corner_radius=8,
                             border_width=1, border_color=STROKE)
        txt.pack(fill="both", expand=True, padx=18, pady=(10, 8))
        txt.insert("end", tr("点击「检查更新」查看本地版本与官方最新版本。\n"))

        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(0, 14))
        q = queue.Queue()
        busy = {"v": False}

        def out(msg):
            q.put(("log", str(msg)))

        def poll():
            try:
                while True:
                    kind, val = q.get_nowait()
                    if kind == "log":
                        txt.insert("end", val + "\n")
                        txt.see("end")
                    elif kind == "busy":
                        busy["v"] = bool(val)
                        state = "disabled" if val else "normal"
                        for b in (btn_check, btn_update, btn_tpl):
                            b.configure(state=state)
                    elif kind == "refresh":
                        self._refresh_engine_rows()
            except queue.Empty:
                pass
            try:
                if win.winfo_exists():
                    win.after(120, poll)
            except Exception:
                pass

        def run_job(fn):
            if busy["v"]:
                return
            busy["v"] = True
            q.put(("busy", True))

            def _job():
                try:
                    fn()
                except Exception as e:
                    out("错误: %s" % str(e)[:300])
                finally:
                    q.put(("busy", False))
                    q.put(("refresh", True))
            threading.Thread(target=_job, daemon=True).start()

        def check():
            out("== 检查更新 ==")
            out("（访问 GitHub API，可能需要几秒…）")

            def _fn():
                rows = tool_updater.check_updates(BASE_DIR)
                for r in rows:
                    name = r["name"]
                    cur = r.get("current") or "未安装"
                    latest = r.get("latest") or "?"
                    if name == "wafw00f":
                        out("  %-10s 当前 %-9s 最新 %-9s  %s"
                            % (name, cur, latest, r.get("note", "")))
                    elif r.get("updatable"):
                        out("  %-10s 当前 %-9s 最新 %-9s  ↑ 可更新"
                            % (name, cur, latest))
                    else:
                        out("  %-10s 当前 %-9s 最新 %-9s  已是最新"
                            % (name, cur, latest))
            run_job(_fn)

        def update_all():
            out("== 一键更新（下载→版本校验→备份→替换）==")

            def _fn():
                res = tool_updater.update_all(
                    BASE_DIR, log=out,
                    progress=lambda p, t: out("[%3d%%] %s" % (p, t)))
                for name, ok, msg in res:
                    out(("  [OK] " if ok else "  [FAIL] ") + "%s: %s" % (name, msg))
                out("更新结束。右侧引擎状态已刷新。")
            run_job(_fn)

        def update_tpl():
            out("== 更新 nuclei 模板 ==")

            def _fn():
                ok, msg = tool_updater.update_templates(BASE_DIR, log=out)
                out(("  [OK] " if ok else "  [FAIL] ") + msg)
            run_job(_fn)

        btn_check = ctk.CTkButton(row, text=tr("检查更新"), width=110, height=32,
                                  corner_radius=8, fg_color=ACCENT,
                                  text_color=ON_ACCENT, hover_color=ACCENT_HOVER,
                                  command=check, font=self.f_body)
        btn_check.pack(side="left")
        btn_update = ctk.CTkButton(row, text=tr("一键更新"), width=110, height=32,
                                   corner_radius=8, fg_color="transparent",
                                   border_width=1, border_color=ACCENT,
                                   text_color=ACCENT, hover_color=CARD_HI,
                                   command=update_all, font=self.f_body)
        btn_update.pack(side="left", padx=(10, 0))
        btn_tpl = ctk.CTkButton(row, text=tr("更新模板"), width=110, height=32,
                                corner_radius=8, fg_color="transparent",
                                border_width=1, border_color=STROKE,
                                text_color=TEXT, hover_color=CARD_HI,
                                command=update_tpl, font=self.f_body)
        btn_tpl.pack(side="left", padx=(10, 0))
        ctk.CTkButton(row, text=tr("关闭"), width=80, height=32, corner_radius=8,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=GRAY, hover_color=CARD_HI,
                      command=win.destroy, font=self.f_body
                      ).pack(side="right")
        win.after(120, poll)
        win.after(400, check)

    def _build_main(self):
        m = ctk.CTkFrame(self, fg_color="transparent")
        m.grid(row=1, column=1, sticky="nsew", padx=20, pady=16)
        self._main = m

        # ---- 主内容整页滑轮（底部内容小屏可见） ----
        # 结果区（tabview）与底部按钮挂在外层固定容器 self._main——
        # 放进滚动容器会被日志框撑爆（点开始后 tabview 区域变成一大块空白）
        self._main_fixed = m
        m = self._main_scroll = ctk.CTkScrollableFrame(
            m, corner_radius=0, fg_color="transparent")
        m.pack(fill="both", expand=True)

        # ---- 目标卡片 ----
        card_t = ctk.CTkFrame(m, corner_radius=10, fg_color=CARD,
                              border_width=1, border_color=STROKE)
        card_t.pack(fill="x")
        head = ctk.CTkFrame(card_t, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(9, 2))
        ctk.CTkLabel(head, text=tr("// TARGET  ·  测绘目标"), font=self.f_mono_sm,
                     text_color=ACCENT).pack(side="left")
        ctk.CTkLabel(head, text=tr("名称 / 域名 / IP / 网段 · 支持多个"), font=self.f_mono_sm,
                     text_color=GRAY).pack(side="right")
        self.var_target = ctk.StringVar()
        self.ent_target = ctk.CTkEntry(
            card_t, textvariable=self.var_target, height=42,
            font=ctk.CTkFont(size=14), corner_radius=8, border_color=STROKE,
            fg_color=TREE_BG,
            placeholder_text=tr("单位名称 / 域名 / IP / 网段 —— 可多个，空格或逗号分隔，支持 1.1.1.1/24"))
        self.ent_target.pack(fill="x", padx=16, pady=(2, 2))
        self.ent_target.bind("<KeyRelease>", lambda e: self._preview_target())
        self.lbl_preview = ctk.CTkLabel(card_t, text=tr("AUTO-DETECT · 自动识别输入类型…"),
                                        text_color=GRAY, font=self.f_mono_sm,
                                        anchor="w")
        self.lbl_preview.pack(anchor="w", padx=16, pady=(0, 7))

        # ---- 模式卡片（点击切换，视觉差异明显） ----
        # ---- 视图切换：外网测绘 / 内网测绘（两个独立页面，防混） ----
        self.seg_view = ctk.CTkSegmentedButton(
            m, values=[tr("🌐 外网测绘"), tr("🖥 内网测绘")],
            command=self._switch_view, font=ctk.CTkFont(size=13, weight="bold"),
            selected_color=ACCENT, selected_hover_color=ACCENT_HOVER,
            unselected_color=CARD, fg_color=CARD, height=30)
        self.seg_view.set(tr("🌐 外网测绘"))
        # 轻量化：固定宽靠左（fill=x 会把两段拉成横贯整行的深蓝色块，笨重）
        self.seg_view.pack(anchor="w", pady=(0, 6))

        self.frm_ext = ctk.CTkFrame(m, fg_color="transparent")
        self.frm_ext.pack(fill="x")

        # ---- 内网测绘页面（独立面板：与外网模式卡完全分开） ----
        self.frm_intranet = ctk.CTkFrame(m, fg_color="transparent")
        it_head = ctk.CTkFrame(self.frm_intranet, corner_radius=8,
                               fg_color=CARD, border_width=1,
                               border_color=STROKE)
        it_head.pack(fill="x")
        ctk.CTkLabel(it_head, text=tr("🖥 内网测绘  //  INTRANET DISCOVERY"),
                     font=ctk.CTkFont(size=15, weight="bold"),
                     text_color=TEXT, anchor="w").pack(anchor="w", padx=14,
                                                      pady=(10, 0))
        ctk.CTkLabel(it_head, text=tr(
            "断网环境专用：自动探测本机主网卡网段开始扫描，发现即登记全部内网资产。"
            "全程不访问外网；SMB 只登记不做凭据尝试；域控只标记不攻击。"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w",
            justify="left", wraplength=900).pack(anchor="w", padx=14,
                                                 pady=(2, 8))
        it_body = ctk.CTkFrame(self.frm_intranet, corner_radius=8,
                               fg_color=CARD, border_width=1,
                               border_color=STROKE)
        it_body.pack(fill="x", pady=(6, 0))
        ctk.CTkLabel(it_body, text=tr("扫描网段（CIDR，可多个空格分隔，留空=自动探测主网卡）"),
                     font=self.f_mono_sm, text_color=GRAY,
                     anchor="w").pack(anchor="w", padx=14, pady=(10, 0))
        self.var_intranet_nets = ctk.StringVar(value="")
        ctk.CTkEntry(it_body, textvariable=self.var_intranet_nets,
                     placeholder_text=tr("如：10.0.0.0/16"),
                     ).pack(fill="x", padx=14, pady=(2, 8))
        self.var_intranet_auto = ctk.BooleanVar(value=True)
        self.var_it_sensitive = ctk.BooleanVar(value=True)
        self.var_it_dirs = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(it_body, text=tr("自动探测本机主网卡网段"),
                      variable=self.var_intranet_auto,
                      progress_color=ACCENT).pack(anchor="w", padx=14, pady=2)
        self.var_it_follow = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(it_body, text=tr("自动续扫发现网段（多层内网，默认关）"),
                      variable=self.var_it_follow,
                      progress_color=ACCENT).pack(anchor="w", padx=14, pady=2)
        ctk.CTkSwitch(it_body, text=tr("敏感路径探测（.git/.env/备份，默认开）"),
                      variable=self.var_it_sensitive,
                      progress_color=ACCENT).pack(anchor="w", padx=14, pady=2)
        ctk.CTkSwitch(it_body, text=tr("目录暴露面扫描（多级字典，较耗时）"),
                      variable=self.var_it_dirs,
                      progress_color=ORANGE).pack(anchor="w", padx=14, pady=2)
        ctk.CTkLabel(it_body, text=tr("禁扫清单（不能碰的资产：IP / IP:端口 / CIDR，逗号分隔）"),
                     font=self.f_mono_sm, text_color=GRAY,
                     anchor="w").pack(anchor="w", padx=14, pady=(8, 0))
        self.var_intranet_skip = ctk.StringVar(value="")
        ctk.CTkEntry(it_body, textvariable=self.var_intranet_skip,
                     placeholder_text=tr("如：10.0.5.0/24,10.0.9.7:3389,10.0.9.9"),
                     ).pack(fill="x", padx=14, pady=(2, 10))
        ctk.CTkLabel(self.frm_intranet, text=tr(
            "// 禁扫清单与端口等高级选项在「高级参数」里配置"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w"
            ).pack(anchor="w", padx=2, pady=(4, 0))


        self._section(self.frm_ext, tr("// MODE  ·  扫描模式（点击卡片切换）"))
        frm_modes = ctk.CTkFrame(self.frm_ext, fg_color="transparent")
        frm_modes.pack(fill="x")
        for c in range(len(MODE_ORDER) - 1):
            frm_modes.grid_columnconfigure(c, weight=1, uniform="modes")
        self.mode_cards = {}
        _card_parent = {"被动": frm_modes, "标准": frm_modes,
                        "复核": frm_modes, "主动": frm_modes,
                        "筛选器": frm_modes, "定向": frm_modes,
                        "自定义": frm_modes, "内网": self.frm_intranet}
        for i, name in enumerate(MODE_ORDER):
            code, color, hover, desc, chips = MODE_META[name]
            card = ctk.CTkFrame(_card_parent[name], corner_radius=10,
                                fg_color=CARD,
                                border_width=1, border_color=STROKE,
                                cursor="hand2")
            if name == "内网":
                continue          # 内网卡单独建（见循环后），避免混用几何管理
            card.grid(row=0, column=i, sticky="nsew",
                      padx=(0 if i == 0 else 6, 0))
            card.grid_columnconfigure(0, weight=1)
            top = ctk.CTkFrame(card, fg_color="transparent")
            top.grid(row=0, column=0, sticky="ew", padx=12, pady=(7, 0))
            idx = ctk.CTkLabel(top, text="0%d" % (i + 1), font=self.f_mono_sm,
                               text_color=GRAY)
            idx.pack(side="left")
            dot = ctk.CTkLabel(top, text="●", font=self.f_mono_sm, text_color="#3d5064")
            dot.pack(side="right")
            title = ctk.CTkLabel(card, text=tr(name), font=ctk.CTkFont(size=14, weight="bold"),
                                 text_color=TEXT, anchor="w")
            title.grid(row=1, column=0, sticky="w", padx=12)
            code_lbl = ctk.CTkLabel(card, text=code, font=self.f_mono_sm,
                                    text_color=GRAY, anchor="w")
            code_lbl.grid(row=2, column=0, sticky="w", padx=12)
            chip = ctk.CTkLabel(card, text=" · ".join(tr(c) for c in chips), font=self.f_mono_sm,
                                text_color=GRAY, anchor="w", justify="left",
                                wraplength=170)
            chip.grid(row=3, column=0, sticky="w", padx=12, pady=(4, 8))
            for w in (card, top, idx, dot, title, code_lbl, chip):
                w.bind("<Button-1>", lambda e, k=name: self._select_mode(k))
            card.bind("<Enter>", lambda e, c=card, k=name: self._mode_hover(c, k, True))
            card.bind("<Leave>", lambda e, c=card, k=name: self._mode_hover(c, k, False))
            self.mode_cards[name] = {"frame": card, "title": title, "code": code_lbl,
                                     "dot": dot, "chip": chip, "index": idx,
                                     "color": color, "hover": hover}
        # 内网大卡（内网容器专属，占满宽）
        _name = "内网"
        _code, _color, _hover, _desc, _chips = MODE_META[_name]
        _card = ctk.CTkFrame(self.frm_intranet, corner_radius=10, fg_color=CARD,
                             border_width=1, border_color=STROKE, cursor="hand2")
        _card.pack(fill="x")
        _idx = ctk.CTkLabel(_card, text="08", font=self.f_mono_sm, text_color=GRAY)
        _idx.pack(anchor="w", padx=12, pady=(7, 0))
        _title = ctk.CTkLabel(_card, text=tr(_name),
                              font=ctk.CTkFont(size=14, weight="bold"),
                              text_color=TEXT, anchor="w")
        _title.pack(anchor="w", padx=12)
        _code_lbl = ctk.CTkLabel(_card, text=_code, font=self.f_mono_sm,
                                 text_color=GRAY, anchor="w")
        _code_lbl.pack(anchor="w", padx=12)
        _chip = ctk.CTkLabel(_card, text=" · ".join(tr(c) for c in _chips),
                             font=self.f_mono_sm, text_color=GRAY, anchor="w")
        _chip.pack(anchor="w", padx=12, pady=(4, 8))
        for _w in (_card, _title, _code_lbl, _chip):
            _w.bind("<Button-1>", lambda e, k=_name: self._select_mode(k))
        _card.bind("<Enter>", lambda e, c=_card, k=_name:
                   self._mode_hover(c, k, True))
        _card.bind("<Leave>", lambda e, c=_card, k=_name:
                   self._mode_hover(c, k, False))
        self.mode_cards[_name] = {"frame": _card, "title": _title,
                                  "code": _code_lbl, "dot": _idx, "chip": _chip,
                                  "index": _idx, "color": _color, "hover": _hover}

        # ---- 能力矩阵（随模式实时变化） ----
        box = ctk.CTkFrame(self.frm_ext, corner_radius=8, fg_color=CARD_HI,
                           border_width=1, border_color=STROKE)
        box.pack(fill="x", pady=(6, 0))
        self.cap_row = ctk.CTkFrame(box, fg_color="transparent")
        self.cap_row.pack(fill="x", padx=14, pady=(6, 1))
        self.cap_labels = {}
        for key in ("被动源", "subfinder", "httpx", "wafw00f", "端口扫描", "nuclei"):
            lbl = ctk.CTkLabel(self.cap_row, text=tr(key), font=self.f_mono_sm,
                               text_color=GRAY)
            lbl.pack(side="left", padx=(0, 16))
            self.cap_labels[key] = lbl
        self.lbl_matrix_note = ctk.CTkLabel(box, text="", font=self.f_mono_sm,
                                            text_color=GRAY, anchor="w")
        self.lbl_matrix_note.pack(fill="x", padx=14, pady=(0, 6))

        # ---- 自定义模式：功能点逐项勾选面板（仅自定义模式显示）----
        # 注意：不用 CTkScrollableFrame——其 canvas 宽度绑定在 pack(fill="x")
        # 下有已知 bug（内容画到可视区外，面板显示空白）。20 项用 3 行网格
        # 放得下，不需要内层滚动。
        # 筛选器模式专属面板：清单文件选择前置（不再藏在高级参数）
        self.frm_scope = ctk.CTkFrame(self.frm_ext, corner_radius=8,
                                      fg_color=CARD, border_width=1,
                                      border_color=STROKE)
        ctk.CTkLabel(self.frm_scope,
                     text=tr("// SCOPE  ·  筛选器：拿现有资产清单来归属分类（不扫描不触碰）"),
                     font=self.f_mono_sm, text_color=ACCENT,
                     anchor="w").pack(fill="x", padx=14, pady=(10, 0))
        ctk.CTkLabel(self.frm_scope, text=tr(
            "两步：① 上方目标框输入判定基准（单位名称/域名/IP）  ② 下面选资产清单文件"
            "——每行一个 URL/域名/IP，结果输出 属于/相似/无关 三份 CSV"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w",
            justify="left", wraplength=1000).pack(fill="x", padx=14, pady=(2, 6))
        srow = ctk.CTkFrame(self.frm_scope, fg_color="transparent")
        srow.pack(fill="x", padx=14, pady=(0, 10))
        ctk.CTkLabel(srow, text=tr("资产清单文件"), font=self.f_mono_sm,
                     text_color=TEXT).pack(side="left")
        ctk.CTkButton(srow, text=tr("浏览选择…"), width=110, height=30,
                      command=self._pick_scope_list).pack(side="right")
        self.lbl_scope_file = ctk.CTkLabel(
            srow, text=tr("（未选择）"), font=self.f_mono_sm,
            text_color=GRAY, anchor="w")
        self.lbl_scope_file.pack(side="right", padx=8)
        self.frm_phases = ctk.CTkScrollableFrame(
            self.frm_ext, height=170, corner_radius=8, fg_color=CARD,
            border_width=1, border_color=STROKE)
        # 顶行：标题 + 快捷操作（grid，第 0 行）
        self.frm_phases.grid_rowconfigure(0, weight=0)
        self.lbl_phases = ctk.CTkLabel(
            self.frm_phases, text=tr("// PHASES  ·  自定义功能点（勾=跑，不勾=跳过）"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w")
        self.lbl_phases.grid(row=0, column=0, columnspan=5, sticky="w",
                             padx=(14, 0), pady=(7, 0))
        for ci, (txt, fn) in enumerate((("全选", self._phases_all),
                                        ("全不选", self._phases_none),
                                        ("反选", self._phases_invert),
                                        ("仅测试类", self._phases_testing))):
            ctk.CTkButton(self.frm_phases, text=tr(txt), width=64, height=22,
                          corner_radius=6, font=self.f_mono_sm,
                          fg_color=CARD_HI, text_color=TEXT,
                          hover_color=STROKE,
                          command=fn).grid(row=0, column=6 + ci, sticky="e",
                                           padx=(2 if ci else 6, 8 if ci == 3 else 2),
                                           pady=(7, 0))
        # 勾选项网格布局：组标题占整行，功能点按面板宽度自适应列数
        # （窄屏 5 列 / 宽屏 10 列），超出高度由外层滑轮滚动
        self.var_phases = {}
        self._phases_cols = 10
        for col in range(10):
            self.frm_phases.grid_columnconfigure(col, weight=1, uniform="ph")
        self.frm_phases.bind("<Configure>", self._phases_reflow)
        gpos = 1   # 行游标（0 行留给顶行标题已在上方）
        gi = 0
        for gname, items in ((tr("资产发现（会扩张范围）"), PHASE_ITEMS[:12]),
                             (tr("测试执行（只碰已知资产）"), PHASE_ITEMS[12:])):
            glbl = ctk.CTkLabel(self.frm_phases, anchor="w",
                                text=("// " + gname), font=self.f_mono_sm,
                                text_color=ORANGE)
            glbl.grid(row=gpos, column=0, columnspan=10, sticky="ew",
                      padx=(14, 14), pady=(6, 0))
            gpos += 1
            gi = 0
            for key, label in items:
                v = ctk.BooleanVar(value=False)
                cb = ctk.CTkCheckBox(
                    self.frm_phases, text=tr(label), variable=v,
                    font=self.f_mono_sm, command=self._phases_refresh_auth,
                    checkbox_width=15, checkbox_height=15,
                    border_width=1, fg_color=ACCENT, hover_color=ACCENT_HOVER)
                cb.grid(row=gpos, column=gi % 10, sticky="w",
                        padx=(14 if gi % 10 == 0 else 2, 2), pady=1)
                gi += 1
                if gi % 10 == 0:
                    gpos += 1
            gpos += 1

        self.var_auth = ctk.BooleanVar(value=False)
        self.sw_auth = ctk.CTkSwitch(
            box, text=tr("我已获得书面授权（主动模式必勾）"), variable=self.var_auth,
            text_color=RED, progress_color=RED, button_color=RED, font=self.f_mono_sm)

        # ---- 运行行 ----
        frm_run = ctk.CTkFrame(m, fg_color="transparent")
        frm_run.pack(fill="x", pady=(8, 0))
        self.btn_start = ctk.CTkButton(
            frm_run, text="▶  " + tr("开始测绘") + " · " + tr("标准"),
            width=200, height=42, corner_radius=9,
            font=ctk.CTkFont(size=15, weight="bold"), fg_color=ACCENT,
            hover_color=ACCENT_HOVER, text_color=ON_ACCENT, command=self._on_start)
        self.btn_start.pack(side="left")
        self.btn_stop = ctk.CTkButton(
            frm_run, text=tr("⏹ 停止并输出"),
            width=128, height=42, corner_radius=9,
            fg_color="transparent", border_width=1, border_color=RED,
            text_color=RED, hover_color="#2a1416", state="disabled",
            command=self._on_stop)
        self.btn_stop.pack(side="left", padx=(10, 0))
        self.btn_pause = ctk.CTkButton(
            frm_run, text=tr("⏸ 暂停"),
            width=104, height=42, corner_radius=9,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, state="disabled",
            command=self._on_pause)
        self.btn_pause.pack(side="left", padx=(10, 0))
        self.bar = ctk.CTkProgressBar(frm_run, height=8, corner_radius=4,
                                      progress_color=ACCENT, fg_color=CARD)
        self.bar.set(0)
        self.bar.pack(side="left", fill="x", expand=True, padx=(18, 0))
        self.lbl_progress = ctk.CTkLabel(
            frm_run, text="0% · " + tr("待开始"), width=300, anchor="w",
            font=self.f_mono_sm, text_color=GRAY)
        self.lbl_progress.pack(side="left", padx=(10, 0))

        # ---- 高级参数（显眼按钮 + 当前状态提示：授权扫描时这些能力默认已开）----
        adv_state = []
        self.lbl_adv_state = ctk.CTkLabel(m, text="", font=self.f_mono_sm,
                                          text_color=GRAY, anchor="w")
        self.btn_adv = ctk.CTkButton(
            m, text="⚙  " + tr("高级参数 // ADVANCED"), width=220, height=32,
            corner_radius=8, fg_color="transparent", hover_color=CARD_HI,
            border_width=1, border_color=STROKE,
            font=self.f_mono_sm, text_color=ACCENT, anchor="w",
            command=self._open_adv)
        self.btn_adv.pack(anchor="w", pady=(5, 0))
        self.lbl_adv_state.pack(anchor="w", padx=(14, 0), pady=(0, 2))

        # ---- 结果卡片 ----
        frm_cards = ctk.CTkFrame(m, fg_color="transparent", height=1)
        frm_cards.pack(fill="x", pady=(8, 4))
        for c in range(3):
            frm_cards.grid_columnconfigure(c, weight=1)
        self.card_confirmed, self.frame_confirmed = self._card(
            frm_cards, 0, tr("确认资产"), GREEN, tr("A ≥ 1 或 B ≥ 2 · 点击筛选"))
        self.card_suspect, self.frame_suspect = self._card(
            frm_cards, 1, tr("疑似资产"), ORANGE, tr("B = 1 或 C ≥ 1 · 点击筛选"))
        self.card_rejected, self.frame_rejected = self._card(
            frm_cards, 2, tr("剔除（存疑）"), GRAY, tr("无关联证据 · 点击筛选"))
        self._card_frames = {
            "确认": (self.frame_confirmed, GREEN),
            "疑似": (self.frame_suspect, ORANGE),
            "存疑": (self.frame_rejected, GRAY),
        }
        self._asset_filter = None
        self._asset_by_iid = {}
        for kind, (fr, _c) in self._card_frames.items():
            self._bind_card(fr, kind)

        # ---- 结果区：资产列表 / 运行日志 ----
        self.tabview = ctk.CTkTabview(
            self._main_fixed, height=340, corner_radius=10,
            command=self._on_tab_change,
            fg_color=CARD, segmented_button_fg_color=PANEL,
            segmented_button_selected_color=ACCENT,
            segmented_button_selected_hover_color=ACCENT_HOVER)
        # 结果区不 expand：固定 340px（缩放窗口不与配置区抢空间——
        # expand 均分在最大化/还原切换时会把日志框拉伸成大空白）
        self.tabview.pack(fill="x", expand=False, pady=(4, 0))
        tab_assets = self.tabview.add(tr("资产列表"))
        tab_breakdown = self.tabview.add(tr("分类总览"))
        tab_apps = self.tabview.add(tr("APP 应用"))
        tab_log = self.tabview.add(tr("运行日志"))
        tab_cruise = self.tabview.add(tr("定时巡航"))
        tab_intranet = self.tabview.add(tr("内网资产"))


        import tkinter.ttk as ttk
        # 内网专属视图：与外网资产确认/筛选完全分开——内网语义是
        # "网段内发现即资产"，不需要人工改判与证据筛选
        itop = ctk.CTkFrame(tab_intranet, fg_color="transparent")
        itop.pack(fill="x", padx=8, pady=(4, 2))
        self.lbl_intranet = ctk.CTkLabel(
            itop, text=tr("// INTRANET  ·  内网资产（发现即登记，不参与外网证据分级）"),
            font=self.f_mono_sm, text_color=ACCENT, anchor="w")
        self.lbl_intranet.pack(side="left")
        self.var_intranet_auto = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(itop, text=tr("自动探测本机网卡网段"),
                      variable=self.var_intranet_auto,
                      progress_color=ACCENT).pack(side="right")
        ctk.CTkLabel(tab_intranet, text=tr(
            "网段来源：--ip 指定 CIDR（可多个）+ 本机网卡；全程不访问外网。"
            "域控/AD 端口只标记不攻击；SMB 只登记不做凭据尝试。"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w"
            ).pack(fill="x", padx=8)
        cols_it = (tr("IP/主机"), tr("端口"), tr("服务"), tr("主机名"), tr("说明"))
        widths_it = (170, 70, 130, 150, 320)
        self.tree_intranet = ttk.Treeview(
            tab_intranet, columns=cols_it, show="headings", selectmode="browse")
        for c, w in zip(cols_it, widths_it):
            self.tree_intranet.heading(c, text=c)
            self.tree_intranet.column(c, width=w, anchor="w")
        vsb_it = ttk.Scrollbar(tab_intranet, orient="vertical",
                               command=self.tree_intranet.yview)
        self.tree_intranet.configure(yscrollcommand=vsb_it.set)
        self.tree_intranet.pack(fill="both", expand=True,
                                padx=(8, 0), pady=(4, 0))
        vsb_it.pack(side="right", fill="y")
        self._intranet_rows = []
        self.lbl_filter = ctk.CTkLabel(
            tab_assets, text=tr("点击上方卡片筛选；再次点击取消 · 双击资产行可人工复核"),
            font=self.f_mono_sm, text_color=GRAY, anchor="w")
        self.lbl_filter.pack(fill="x", padx=8, pady=(2, 1))

        # ---- 批量操作工具栏 ----
        frm_sel = ctk.CTkFrame(tab_assets, fg_color="transparent")
        frm_sel.pack(fill="x", padx=8, pady=(0, 3))
        self.btn_select_all = ctk.CTkButton(
            frm_sel, text="☐ " + tr("全选"), width=82, height=26, corner_radius=6,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=ACCENT, hover_color=CARD_HI, font=self.f_mono_sm,
            command=self._toggle_select_all)
        self.btn_select_all.pack(side="left")
        for label, val, color in ((tr("标记确认"), "确认", GREEN),
                                  (tr("标记疑似"), "疑似", ORANGE),
                                  (tr("标记存疑"), "存疑", GRAY)):
            ctk.CTkButton(
                frm_sel, text=label, width=76, height=26, corner_radius=6,
                fg_color="transparent", border_width=1, border_color=color,
                text_color=color, hover_color=CARD_HI, font=self.f_mono_sm,
                command=lambda v=val: self._bulk_mark(v)
            ).pack(side="left", padx=(6, 0))
        ctk.CTkButton(
            frm_sel, text=tr("复制URL"), width=74, height=26, corner_radius=6,
            fg_color="transparent", border_width=1, border_color=ACCENT,
            text_color=ACCENT, hover_color=CARD_HI, font=self.f_mono_sm,
            command=lambda: self._copy_selected("url")
        ).pack(side="left", padx=(12, 0))
        ctk.CTkButton(
            frm_sel, text=tr("复制主机"), width=74, height=26, corner_radius=6,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, font=self.f_mono_sm,
            command=lambda: self._copy_selected("host")
        ).pack(side="left", padx=(6, 0))
        ctk.CTkButton(
            frm_sel, text=tr("导出选中CSV"), width=96, height=26, corner_radius=6,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, font=self.f_mono_sm,
            command=self._export_selected
        ).pack(side="left", padx=(6, 0))
        self.var_asset_search = ctk.StringVar(value="")
        ent_search = ctk.CTkEntry(
            frm_sel, textvariable=self.var_asset_search, width=170, height=26,
            placeholder_text=tr("搜索主机 / IP / 标题…"), font=self.f_mono_sm)
        ent_search.pack(side="left", padx=(12, 0))
        ent_search.bind("<KeyRelease>", lambda e: self._render_assets())
        self.lbl_sel = ctk.CTkLabel(frm_sel, text=tr("已选 0"), width=70,
                                    anchor="e", font=self.f_mono_sm,
                                    text_color=GRAY)
        self.lbl_sel.pack(side="right")

        cols = tuple(tr(x) for x in ("选", "分类", "主机", "IP", "端口", "标题", "敏感发现", "归属说明", "云"))
        widths = (32, 54, 160, 100, 46, 145, 100, 220, 80)
        self.tree = ttk.Treeview(tab_assets, columns=cols, show="headings",
                                 selectmode="browse")
        for c, w in zip(cols, widths):
            self.tree.heading(c, text=c,
                              command=(lambda cc=c: self._sort_by(cc)))
            self.tree.column(c, width=w, anchor="w")
        self._tree_col_base = dict(zip(cols, widths))   # 响应式缩放的基准列宽
        vsb = ttk.Scrollbar(tab_assets, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.tag_configure("confirmed", foreground=GREEN)
        self.tree.tag_configure("suspect", foreground=ORANGE)
        self.tree.tag_configure("unknown", foreground=GRAY)
        self.tree.tag_configure("cloudtag", foreground=ACCENT)
        self.tree.bind("<Double-1>", self._on_tree_double)
        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Control-a>", self._on_select_all_key)
        self.tree.bind("<Control-c>", lambda e: self._copy_selected("url"))
        self.tree.bind("<Button-3>", self._on_tree_right)

        # APP 应用标签页（App Store 发现的移动端资产）
        acols = tuple(tr(x) for x in ("应用名", "开发者", "包名", "归属依据"))
        awidths = (240, 320, 260, 260)
        self.tree_apps = ttk.Treeview(tab_apps, columns=acols, show="headings",
                                      selectmode="browse")
        for c, w in zip(acols, awidths):
            self.tree_apps.heading(c, text=c)
            self.tree_apps.column(c, width=w, anchor="w")
        avsb = ttk.Scrollbar(tab_apps, orient="vertical", command=self.tree_apps.yview)
        self.tree_apps.configure(yscrollcommand=avsb.set)
        self.tree_apps.pack(side="left", fill="both", expand=True)
        avsb.pack(side="right", fill="y")

        # 分类总览标签页（学习同类商业平台的报告结构：按资产类型分栏）
        self.txt_breakdown = ctk.CTkTextbox(
            tab_breakdown, font=ctk.CTkFont(family=MONO, size=12),
            wrap="word", corner_radius=8, fg_color=TREE_BG, border_width=0)
        self.txt_breakdown.pack(fill="both", expand=True, padx=6, pady=6)
        self.txt_breakdown.insert("end", tr("扫描完成后这里会显示资产分类汇总"
                                            "（WEB / 非WEB / 云 / APP / 敏感发现 / 来源贡献）。\n"))
        self.txt_breakdown.configure(state="disabled")

        self._style_treeview()

        self.txt_log = ctk.CTkTextbox(tab_log, font=ctk.CTkFont(family=MONO, size=12),
                                      wrap="word", corner_radius=8,
                                      fg_color=TREE_BG, border_width=0)
        self.txt_log.pack(fill="both", expand=True)
        self.txt_log.configure(state="disabled")
        self._apply_log_palette("dark")
        self._build_cruise_tab(tab_cruise)
        self.tabview.set(tr("运行日志"))

        # ---- 底部操作（先 pack 到底部，保证标签页不会把它挤掉） ----
        # ---- 结果区高度拖拽把手（上下拉缩放，同主流 IDE 的分隔条） ----
        grip = ctk.CTkFrame(self._main_fixed, height=6, corner_radius=3,
                            fg_color=STROKE, cursor="sb_v_double_arrow")
        grip._is_grip = True
        grip.pack(fill="x", padx=2, pady=(4, 0), before=self.tabview)
        grip.bind("<ButtonPress-1>", lambda e: self._grip_start(e, grip))
        grip.bind("<B1-Motion>", lambda e: self._grip_drag(e))
        grip.bind("<ButtonRelease-1>", self._grip_release)
        self._grip_y = None
        self._grip_hover_hint()

        frm_done = ctk.CTkFrame(self._main_fixed, fg_color="transparent")
        frm_done.pack(side="bottom", fill="x", pady=(8, 0), before=self.tabview)
        self.btn_report = ctk.CTkButton(
            frm_done, text=tr("⬇  生成报告…"), width=150, height=38, corner_radius=8,
            fg_color=ACCENT, hover_color=ACCENT_HOVER,
            text_color=ON_ACCENT,
            text_color_disabled="#0b3b45",
            font=ctk.CTkFont(size=13, weight="bold"),
            state="disabled", command=self._open_report_dialog)
        self.btn_report.pack(side="left")
        self.btn_open_out = ctk.CTkButton(
            frm_done, text=tr("📁 打开输出文件夹"), width=150, height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, state="disabled",
            command=self._open_out)
        self.btn_open_out.pack(side="left", padx=8)
        self.btn_open_html = ctk.CTkButton(
            frm_done, text=tr("🌐 查看网页报告"), width=140, height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, state="disabled",
            command=self._open_html)
        self.btn_open_html.pack(side="left")
        self.btn_open_report = ctk.CTkButton(
            frm_done, text=tr("📄 查看MD报告"), width=130, height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color=STROKE,
            text_color=TEXT, hover_color=CARD_HI, state="disabled",
            command=self._open_report)
        self.btn_open_report.pack(side="left", padx=8)

    def _card(self, parent, col, caption, color, hint=""):
        f = ctk.CTkFrame(parent, corner_radius=10, fg_color=CARD, height=74,
                         border_width=1, border_color=STROKE)
        f.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 0))
        ctk.CTkFrame(f, width=3, height=1, fg_color=color, corner_radius=2
                     ).pack(side="left", fill="y")
        num = ctk.CTkLabel(f, text="0",
                           font=ctk.CTkFont(family=MONO, size=26, weight="bold"),
                           text_color=color, width=52, anchor="w")
        num.pack(side="left", padx=(12, 2), pady=6)
        txt = ctk.CTkFrame(f, fg_color="transparent")
        txt.pack(side="left", fill="both", expand=True, padx=(0, 10), pady=6)
        ctk.CTkLabel(txt, text=caption, text_color=TEXT, anchor="w",
                     font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w")
        if hint:
            ctk.CTkLabel(txt, text=hint, text_color=GRAY, anchor="w",
                         font=self.f_mono_sm).pack(anchor="w")
        return num, f

    def _build_advanced_dialog(self):
        win = ctk.CTkToplevel(self)
        win.title("高级参数 · CyberCensus")
        win.geometry("980x720")
        win.minsize(880, 560)
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.withdraw()
        win.protocol("WM_DELETE_WINDOW", win.withdraw)
        self.adv_win = win

        ctk.CTkLabel(win, text=tr("// ADVANCED  ·  高级参数（改完点「完成」生效）"),
                     font=self.f_mono_sm, text_color=ACCENT
                     ).pack(anchor="w", padx=20, pady=(14, 0))

        # 可滚动内容区：内容多时滚轮下滑，右侧不再截断
        f = ctk.CTkScrollableFrame(win, corner_radius=10, fg_color=CARD,
                                   border_width=1, border_color=STROKE)
        f.pack(fill="both", expand=True, padx=16, pady=10)
        f.grid_columnconfigure(1, weight=1)   # 输入列随窗口拉伸，不再挤截开关
        f.grid_columnconfigure(3, weight=1)
        ctk.CTkLabel(f, text=tr("并发线程")).grid(row=0, column=0, sticky="e", padx=(14, 4), pady=6)
        self.cmb_threads = ctk.CTkComboBox(f, values=["10", "20", "50", "100"],
                                           width=90)
        self.cmb_threads.set("20")
        self.cmb_threads.grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(f, text=tr("每平台取几页")).grid(row=0, column=2, sticky="e", padx=(16, 4))
        self.cmb_pages = ctk.CTkComboBox(f, values=["1", "2", "3", "5"], width=90)
        self.cmb_pages.set("1")
        self.cmb_pages.grid(row=0, column=3, sticky="w")
        self.var_debug = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("调试：显示平台查询语句"), variable=self.var_debug,
                      progress_color=ACCENT
                      ).grid(row=0, column=4, sticky="w", padx=16)

        ctk.CTkLabel(f, text=tr("端口扫描范围")).grid(row=1, column=0, sticky="e", padx=(14, 4), pady=6)
        self.cmb_top = ctk.CTkComboBox(
            f, values=["0", "50", "100", "200", "1000", "10000"], width=90)
        self.cmb_top.set("0")
        self.cmb_top.grid(row=1, column=1, sticky="w")
        ctk.CTkLabel(f, text=tr("自定义端口")).grid(row=1, column=2, sticky="e", padx=(16, 4))
        self.var_ports = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_ports, width=150,
                     placeholder_text="80,443,8000-8100").grid(row=1, column=3, sticky="w")
        self.var_fullports = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("扫全部65535端口(很慢)"), variable=self.var_fullports,
                      progress_color=ACCENT
                      ).grid(row=1, column=4, sticky="w", padx=16)
        self.var_cscan = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("扫主IP所在C段(需授权)"), variable=self.var_cscan,
                      progress_color=ACCENT
                      ).grid(row=1, column=5, sticky="w", padx=(8, 14))
        self.var_udp = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(f, text=tr("UDP端口探测(需授权,慢)"), variable=self.var_udp,
                      progress_color=ACCENT
                      ).grid(row=2, column=5, sticky="w", padx=(8, 14))

        ctk.CTkLabel(f, text=tr("输出目录")).grid(row=2, column=0, sticky="e", padx=(14, 4), pady=6)
        self.var_out = ctk.StringVar(value="cybercensus_out")
        ctk.CTkEntry(f, textvariable=self.var_out).grid(row=2, column=1, columnspan=3,
                                                        sticky="we", padx=(0, 4))
        ctk.CTkButton(f, text=tr("浏览…"), width=70, command=self._browse_out
                      ).grid(row=2, column=4, sticky="w")

        self.var_sensitive = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(f, text=tr("敏感文件探测(.git/.env/备份/后台)"),
                      variable=self.var_sensitive, progress_color=ACCENT
                      ).grid(row=3, column=0, columnspan=3, sticky="w", padx=(14, 0), pady=2)

        self.var_ext = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(f, text=tr("本机装的外部工具参与(subfinder等)"),
                      variable=self.var_ext, progress_color=ACCENT
                      ).grid(row=3, column=3, columnspan=3, sticky="w", padx=(14, 0), pady=2)

        ctk.CTkLabel(f, text=tr("扫完通知机器人")).grid(row=4, column=0, sticky="e",
                                                 padx=(14, 4), pady=6)
        self.var_webhook = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_webhook, placeholder_text=tr("钉钉/企业微信/飞书机器人 URL（可选）")
                     ).grid(row=4, column=1, columnspan=4, sticky="we", padx=(0, 14))

        ctk.CTkLabel(f, text=tr("APP/小程序包(本地)")).grid(row=5, column=0, sticky="e",
                                                 padx=(14, 4), pady=6)
        self.var_packages = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_packages,
                     placeholder_text=tr("APK / .wxapkg 文件或目录，多个用 ; 分隔（本地静态扫描）")
                     ).grid(row=5, column=1, columnspan=3, sticky="we", padx=(0, 4))
        ctk.CTkButton(f, text=tr("文件…"), width=64, command=self._pick_packages
                      ).grid(row=5, column=4, sticky="w")
        ctk.CTkButton(f, text=tr("目录…"), width=64, command=self._pick_package_dir
                      ).grid(row=5, column=5, sticky="w", padx=(6, 14))

        ctk.CTkLabel(f, text=tr("外部理解结果JSON(可选)")).grid(row=6, column=0, sticky="e",
                                                  padx=(14, 4), pady=6)
        self.var_intel = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_intel,
                     placeholder_text=tr("外部模型/子 agent 产出的 intel.json（别名/查询词/候选域）")
                     ).grid(row=6, column=1, columnspan=4, sticky="we", padx=(0, 4))
        ctk.CTkButton(f, text=tr("文件…"), width=64, command=self._pick_intel
                      ).grid(row=6, column=5, sticky="w", padx=(6, 14))

        self.var_fast = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("快速模式：跳过慢阶段换速度（覆盖会下降）"),
                      variable=self.var_fast, progress_color=ORANGE
                      ).grid(row=7, column=0, columnspan=6, sticky="w",
                             padx=(14, 0), pady=(8, 4))

        self.var_paths = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(f, text=tr("采集 robots/sitemap/前端接口路径"),
                      variable=self.var_paths, progress_color=ACCENT
                      ).grid(row=8, column=0, columnspan=6, sticky="w",
                             padx=(14, 0), pady=(0, 4))

        self.var_pkw = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("测绘平台按名称关键词搜(区县短名用)"),
                      variable=self.var_pkw, progress_color=ORANGE
                      ).grid(row=9, column=0, columnspan=6, sticky="w",
                             padx=(14, 0), pady=(0, 6))

        ctk.CTkLabel(f, text=tr("目标 ASN(运营商网段)")).grid(row=10, column=0, sticky="e",
                                              padx=(14, 4), pady=4)
        self.var_asn = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_asn,
                     placeholder_text=tr("AS12345（可多个，逗号分隔）；只列宣告网段作线索")
                     ).grid(row=10, column=1, columnspan=3, sticky="we", padx=(0, 6))
        self.var_scan_asn = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("扫这些网段(需授权!上限4096 IP)"),
                      variable=self.var_scan_asn, progress_color=RED
                      ).grid(row=10, column=4, columnspan=2, sticky="w", padx=(0, 10))

        ctk.CTkLabel(f, text=tr("持续监控(分钟)")).grid(row=11, column=0, sticky="e",
                                              padx=(14, 4), pady=(4, 10))
        self.var_watch = ctk.StringVar(value="0")
        ctk.CTkEntry(f, textvariable=self.var_watch, width=80,
                     placeholder_text="0").grid(row=11, column=1, sticky="w")
        ctk.CTkLabel(f, text=tr("分钟；0=关闭。每轮扫描结束自动重扫并对比基线（Ctrl+C/关闭窗口停止）"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).grid(row=11, column=2, columnspan=4, sticky="w", padx=(0, 10))

        ctk.CTkLabel(f, text=tr("资产范围文件(客户清单)")).grid(row=12, column=0, sticky="e",
                                                  padx=(14, 4), pady=6)
        self.var_scope_file = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_scope_file,
                     placeholder_text=tr("每行一个 URL/域名/IP，结果标注为 范围内/相似/无关")
                     ).grid(row=12, column=1, columnspan=4, sticky="we", padx=(0, 4))
        ctk.CTkButton(f, text=tr("文件…"), width=64, command=self._pick_scope_file
                      ).grid(row=12, column=5, sticky="w", padx=(6, 14))

        self.var_only_scope = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(f, text=tr("只看范围内/相似资产(过滤无关)"),
                      variable=self.var_only_scope, progress_color=ACCENT
                      ).grid(row=13, column=0, columnspan=3, sticky="w",
                             padx=(14, 0), pady=(0, 6))
        # 筛选器模式已上移为主界面模式卡（v0.21.4）——高级参数里保留变量兼容旧配置
        self.var_scope_check = ctk.BooleanVar(value=False)
        ctk.CTkLabel(f, text=tr("筛选器模式已上移至主界面模式卡「筛选器」"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).grid(row=13, column=3, columnspan=3, sticky="w",
                            padx=(14, 0), pady=(0, 6))

        ctk.CTkLabel(f, text=tr("报告保留(轮数)")).grid(row=14, column=0, sticky="e",
                                              padx=(14, 4), pady=(0, 6))
        self.var_keep = ctk.StringVar(value="0")
        ctk.CTkEntry(f, textvariable=self.var_keep, width=80,
                     placeholder_text="0").grid(row=14, column=1, sticky="w")
        ctk.CTkLabel(f, text=tr("轮；0=不清理。长期巡航建议 20~50，只删旧报告不动基线"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).grid(row=14, column=2, columnspan=4, sticky="w", padx=(0, 10))

        ctk.CTkLabel(f, text=tr("端口字典(自定义列表)")).grid(row=15, column=0, sticky="e",
                                              padx=(14, 4), pady=(0, 6))
        self.var_ports_file = ctk.StringVar(value="")
        ctk.CTkEntry(f, textvariable=self.var_ports_file,
                     placeholder_text=tr("端口字典文件：每行/逗号分隔，支持 8000-8100 与 # 注释")
                     ).grid(row=15, column=1, columnspan=4, sticky="we", padx=(0, 4))
        ctk.CTkButton(f, text=tr("文件…"), width=64, command=self._pick_ports_file
                      ).grid(row=15, column=5, sticky="w", padx=(6, 14))

        ctk.CTkLabel(win, text=tr("提示：平台翻页越多越慢、越费配额；全端口扫描建议仅在授权窗口期使用。"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).pack(anchor="w", padx=22, pady=(2, 0))
        frm = ctk.CTkFrame(win, fg_color="transparent")
        frm.pack(fill="x", padx=20, pady=(6, 12))
        ctk.CTkButton(frm, text=tr("完成"), width=110, height=32, corner_radius=8,
                      fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color=ON_ACCENT,
                      font=ctk.CTkFont(size=13, weight="bold"),
                      command=win.withdraw).pack(side="right")

    def _open_adv(self):
        self.adv_win.deiconify()
        self.adv_win.lift()
        self.adv_win.focus_force()

    # ---- 外网/内网 两页切换 ----
    def _switch_view(self, value):
        """外网测绘 / 内网测绘 页面切换。"""
        if value == tr("🖥 内网测绘"):
            self.frm_ext.pack_forget()
            self.frm_intranet.pack(fill="x")
            self._select_mode("内网")
            try:
                self.tabview.set(tr("内网资产"))
            except Exception:
                pass
        else:
            self.frm_intranet.pack_forget()
            self.frm_ext.pack(fill="x")
            if self._mode == "内网":
                self._select_mode("标准")

    # ---- 模式切换（视觉联动：卡片 / 能力矩阵 / 主按钮 / 进度条 / 标签页）----
    def _mode_hover(self, card, name, on):
        if name == self._mode:
            return
        card.configure(border_color=STROKE_HI if on else STROKE)

    def _select_mode(self, name, initial=False):
        meta = MODE_META.get(name)
        if not meta:
            return
        code, color, hover, desc, chips = meta
        self._mode = name
        for n, w in self.mode_cards.items():
            sel = (n == name)
            w["frame"].configure(fg_color=CARD_HI if sel else CARD,
                                 border_color=w["color"] if sel else STROKE,
                                 border_width=2 if sel else 1)
            w["title"].configure(text_color=w["color"] if sel else TEXT)
            w["code"].configure(text_color=w["color"] if sel else GRAY)
            w["index"].configure(text_color=w["color"] if sel else GRAY)
            w["dot"].configure(text_color=w["color"] if sel else "#3d5064")
            w["chip"].configure(text_color=TEXT if sel else GRAY)
        caps = dict(MODE_CAPS.get(name, ()))
        for key, lbl in self.cap_labels.items():
            on = caps.get(key, False)
            lbl.configure(text=("● " if on else "○ ") + tr(key),
                          text_color=color if on else "#3d5064")
        self.lbl_matrix_note.configure(text="//  " + tr(MODE_HINTS.get(name, "")),
                                       text_color=GRAY)
        self.btn_start.configure(text="▶  " + tr("开始测绘") + " · " + tr(name),
                                 fg_color=color, hover_color=hover)
        self.btn_report.configure(fg_color=color, hover_color=hover)
        self.bar.configure(progress_color=color)
        self.tabview.configure(segmented_button_selected_color=color,
                               segmented_button_selected_hover_color=hover)
        self.lbl_mode_tag.configure(text=code, text_color=color)
        # 内网模式：切到内网页容器（外网模式卡/矩阵隐藏）
        try:
            if name == "内网":
                self.frm_ext.pack_forget()
                self.frm_intranet.pack(fill="x")
                self.seg_view.set(tr("🖥 内网测绘"))
            else:
                self.frm_intranet.pack_forget()
                self.frm_ext.pack(fill="x")
        except Exception:
            pass
        # 自定义模式：显示功能勾选面板；其它模式隐藏
        try:
            if name == "自定义":
                self.frm_phases.pack(fill="x", pady=(6, 0))
                if not any(v.get() for v in self.var_phases.values()):
                    self._phases_preset_active()   # 首次切换默认勾全套（同主动模式）
            else:
                self.frm_phases.pack_forget()
        except Exception:
            pass
        # 筛选器模式：显示清单文件前置面板；其它模式隐藏
        try:
            if name == "筛选器":
                self.frm_scope.pack(fill="x", pady=(6, 0))
            else:
                self.frm_scope.pack_forget()
        except Exception:
            pass
        # 授权开关：主动模式必显；自定义勾了主动类能力（端口/复核/探测/敏感路径）也必显
        need_auth = name in ("主动", "内网") or (
            name == "自定义" and bool(
                {"active3", "verify", "probe3", "sensitive"} &
                set(self._selected_phases())))
        if need_auth:
            self.sw_auth.pack(side="right", padx=(0, 6))
        else:
            self.sw_auth.pack_forget()
        # 高级参数状态提示：让用户知道当前模式下哪些能力默认已开
        try:
            self._update_adv_hint(name)
        except Exception:
            pass

    # ---- 自定义模式：功能点勾选快捷操作 ----
    def _phases_refresh_auth(self):
        """自定义勾选变化 → 授权开关同步显示/隐藏 + 提示行刷新。"""
        need = bool({"active3", "verify", "probe3", "sensitive"} &
                    set(self._selected_phases()))
        if self._mode == "自定义":
            if need:
                self.sw_auth.pack(side="right", padx=(0, 6))
            else:
                self.sw_auth.pack_forget()
            try:
                self._update_adv_hint("自定义")
            except Exception:
                pass

    def _phases_reflow(self, event=None):
        """面板宽度变化 → 按宽度重排功能点列数（窄屏 5 列，宽屏 10 列）。"""
        try:
            w = self.frm_phases.winfo_width()
            if w < 50:
                return
            cols = max(4, min(10, w // 150))
            if cols == self._phases_cols:
                return
            self._phases_cols = cols
            row = 1
            for gname, items in ((tr("资产发现（会扩张范围）"), PHASE_ITEMS[:12]),
                                 (tr("测试执行（只碰已知资产）"),
                                  PHASE_ITEMS[12:])):
                glbl = [c for c in self.frm_phases.winfo_children()
                        if isinstance(c, ctk.CTkLabel)
                        and ("// " + gname) == c.cget("text")]
                if glbl:
                    glbl[0].grid(row=row, column=0, columnspan=cols, sticky="ew")
                row += 1
                gi = 0
                for key, _label in items:
                    cb = [c for c in self.frm_phases.winfo_children()
                          if isinstance(c, ctk.CTkCheckBox)
                          and c.cget("text") == tr(_label)]
                    if cb:
                        cb[0].grid(row=row, column=gi % cols, sticky="w")
                    gi += 1
                    if gi % cols == 0:
                        row += 1
                row += 1
        except Exception:
            pass

    def _phases_setall(self, val):
        for v in self.var_phases.values():
            v.set(val)
        if self._mode == "自定义":
            self._phases_refresh_auth()

    def _phases_all(self):
        self._phases_setall(True)

    def _phases_none(self):
        self._phases_setall(False)

    def _phases_invert(self):
        for v in self.var_phases.values():
            v.set(not v.get())

    def _phases_testing(self):
        """快捷预设：只勾测试执行类——等价"只测给定范围资产"。"""
        for k, v in self.var_phases.items():
            v.set(k not in PHASE_DISCOVERY)

    def _phases_preset_active(self):
        """首次切到自定义的默认：勾主动模式全套（测试类全开 + 发现类全开）。"""
        self._phases_setall(True)

    def _selected_phases(self):
        return [k for k, v in self.var_phases.items() if v.get()]

    def _update_adv_hint(self, mode=None):
        """高级参数按钮下方的状态行：当前模式默认开启/关闭的关键能力。"""
        mode = mode or getattr(self, "_mode", "标准")
        if mode == "定向":
            tip = tr("✓ 定向模式：只测上方输入的 IP/域名（端口+Web+敏感路径），不发现新资产；多个目标空格/逗号分隔，支持 1.1.1.1/24 网段")
        elif mode == "内网":
            tip = tr("✓ 内网模式：本机网卡网段自动探测 + 存活/服务/域控识别 + 主机名枚举，全程不访问外网；目标框可填 CIDR 精确指定网段（如 10.0.0.0/24）")
        elif mode == "自定义":
            sel = self._selected_phases()
            if not sel:
                tip = tr("自定义模式：至少勾选一个功能点")
            elif set(sel) <= PHASE_DISCOVERY:
                tip = tr("自定义模式：只勾了发现类——只做信息收集，不触碰目标")
            elif not (set(sel) & PHASE_DISCOVERY):
                tip = tr("自定义模式：只勾了测试类——只测上方给定范围资产，不发现新资产")
            else:
                tip = (tr("自定义模式：勾了 %d 个功能点") % len(sel))
        elif mode == "主动":
            tip = tr("✓ 主动模式默认：敏感文件60+条 · UDP探测 · 端口TOP100 —— 高级参数可调整")
        elif mode == "复核":
            tip = tr("复核模式：疑似资产HTTP复核；敏感文件/端口需主动模式")
        elif mode == "被动":
            tip = tr("被动模式：零触碰目标；全部主动能力关闭")
        else:
            tip = tr("标准模式：锚点探测建证据；端口/敏感文件/UDP 需主动模式")
        try:
            self.lbl_adv_state.configure(text=tip, text_color=GRAY)
        except Exception:
            pass

    # ---- 定时巡航面板（GUI 版 --tasks） ----
    def _build_cruise_tab(self, tab):
        import tkinter.ttk as ttk
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", pady=(4, 4))
        ctk.CTkLabel(top, text=tr("任务文件")).pack(side="left", padx=(0, 6))
        self.var_cruise_file = ctk.StringVar(
            value=os.path.join(BASE_DIR, "tasks.json"))
        ctk.CTkEntry(top, textvariable=self.var_cruise_file, width=330
                     ).pack(side="left")
        ctk.CTkButton(top, text=tr("浏览…"), width=62, command=self._cruise_pick
                      ).pack(side="left", padx=6)
        ctk.CTkButton(top, text=tr("刷新"), width=56, command=self._cruise_reload
                      ).pack(side="left")
        ctk.CTkButton(top, text=tr("+ 当前目标"), width=96,
                      command=self._cruise_add_current).pack(side="left", padx=6)
        self.btn_cruise_stop = ctk.CTkButton(
            top, text=tr("■ 停止"), width=70, state="disabled",
            command=self._cruise_stop)
        self.btn_cruise_stop.pack(side="right")
        self.btn_cruise_start = ctk.CTkButton(
            top, text=tr("▶ 启动后台巡航"), width=124, fg_color=ACCENT,
            text_color=ON_ACCENT, command=self._cruise_start)
        self.btn_cruise_start.pack(side="right", padx=6)
        ctk.CTkButton(top, text=tr("立即执行一次"), width=100,
                      command=self._cruise_once).pack(side="right", padx=6)

        self.lbl_cruise = ctk.CTkLabel(tab, text="", font=self.f_mono_sm,
                                       text_color=GRAY, anchor="w")
        self.lbl_cruise.pack(fill="x", pady=(0, 4))

        cols = tuple(tr(x) for x in ("任务", "周期", "上次运行", "下次运行", "状态"))
        widths = (220, 80, 150, 150, 260)
        self.tree_cruise = ttk.Treeview(tab, columns=cols, show="headings",
                                        selectmode="browse")
        for c, w in zip(cols, widths):
            self.tree_cruise.heading(c, text=c)
            self.tree_cruise.column(c, width=w, anchor="w")
        vsb = ttk.Scrollbar(tab, orient="vertical",
                            command=self.tree_cruise.yview)
        self.tree_cruise.configure(yscrollcommand=vsb.set)
        self.tree_cruise.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self._cruise_proc = None
        self._cruise_reload()

    def _cruise_pick(self):
        p = filedialog.askopenfilename(
            title="选择定时巡航任务文件",
            filetypes=[("JSON", "*.json"), ("所有文件", "*.*")])
        if p:
            self.var_cruise_file.set(p)
            self._cruise_reload()

    def _cruise_path(self):
        return self.var_cruise_file.get().strip() or os.path.join(BASE_DIR, "tasks.json")

    def _cruise_reload(self):
        if not hasattr(self, "tree_cruise"):
            return
        self.tree_cruise.delete(*self.tree_cruise.get_children())
        p = self._cruise_path()
        if not os.path.isfile(p):
            self.lbl_cruise.configure(text=tr("任务文件不存在：%s") % p, text_color=ORANGE)
            return
        try:
            tasks = cybercensus.load_task_file(p)
        except Exception as e:
            self.lbl_cruise.configure(text=tr("任务文件解析失败：%s") % str(e)[:100],
                                      text_color=RED)
            return
        try:
            with open(p + ".state.json", "r", encoding="utf-8") as f:
                state = json.load(f)
        except Exception:
            state = {}
        now = time.time()
        for i, t in enumerate(tasks):
            name = cybercensus._task_name(t, i)
            st = state.get(name) or {}
            last = float(st.get("last_run") or 0)
            every = cybercensus.parse_interval(t.get("every"), 86400)
            nxt = "待运行" if not last else time.strftime(
                "%Y-%m-%d %H:%M", time.localtime(last + every))
            enabled = t.get("enabled", True) is not False
            argv = cybercensus._task_argv(t)
            if not enabled:
                status = "已停用"
            elif cybercensus._task_is_active(argv) and not t.get("authorized"):
                status = "缺 authorized，不会执行"
            elif st.get("last_rc") not in (None, 0):
                status = "上轮失败 rc=%s" % st.get("last_rc")
            else:
                status = "正常"
            self.tree_cruise.insert("", "end", values=(
                name, str(t.get("every") or "24h"),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(last)) if last else "从未",
                nxt, status))
        self.lbl_cruise.configure(
            text=tr("共 %d 个任务；状态文件：%s.state.json") % (len(tasks), p),
            text_color=GRAY)

    def _cruise_add_current(self):
        target = self.ent_target.get().strip()
        if not target:
            messagebox.showwarning("缺少目标", "请先在目标框输入名称/域名/IP。")
            return
        from tkinter import simpledialog
        name = simpledialog.askstring(
            "加入定时巡航", "任务名称（显示用）：", parent=self,
            initialvalue=target[:24])
        if not name:
            return
        every = simpledialog.askstring(
            "加入定时巡航", "周期：30m / 6h / 1d / 7d", parent=self,
            initialvalue="24h")
        if not every:
            return
        mode = self._mode
        active = (mode == "active")
        if active and not messagebox.askyesno(
                "授权确认", "该任务包含主动扫描，确认你已获得书面授权？"):
            return
        argv = []
        for tok in re.split(r"[\s,;]+", target):
            if not tok:
                continue
            kind = cybercensus.classify_target(tok)
            if kind == "ip" or kind == "cidr":
                argv += ["--ip", tok]
            elif kind == "domain":
                argv += ["-d", tok]
            else:
                argv += ["-n", tok]
        safe = re.sub(r'[\\/:*?"<>|]+', "_", name).strip("._") or "task"
        outdir = os.path.join(self.var_out.get().strip() or "cybercensus_out", safe)
        argv += ["--out", outdir, "--formats", "html,md,csv,json"]
        if mode == "passive":
            argv.append("--no-probe")
        elif mode == "verify":
            argv.append("--verify")
        elif mode == "active":
            argv += ["--active", "--top", "100"]
        keep = _to_int(self.var_keep.get(), 0)
        if keep > 0:
            argv += ["--keep", str(keep)]
        if self.var_ports_file.get().strip():
            argv += ["--ports-file", self.var_ports_file.get().strip()]
        top = _to_int(self.cmb_top.get(), 0)
        if top > 0:
            argv += ["--top", str(top)]
        if self.var_scope_file.get().strip():
            argv += ["--scope-file", self.var_scope_file.get().strip()]
        if self.var_only_scope.get():
            argv.append("--only-scope")
        if self.var_webhook.get().strip():
            argv += ["--webhook", self.var_webhook.get().strip()]
        p = self._cruise_path()
        try:
            if os.path.isfile(p):
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                data = {}
            if not isinstance(data, dict):
                data = {"tasks": data}
            data.setdefault("tasks", []).append({
                "name": name, "argv": argv, "every": every.strip(),
                "enabled": True, "authorized": bool(active),
            })
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
        except Exception as e:
            messagebox.showerror("保存失败", str(e))
            return
        self._cruise_reload()
        self.tabview.set(tr("定时巡航"))
        self._append_log("已加入定时巡航：%s（%s）" % (name, every), "+")

    def _cruise_cmd(self, once=False):
        p = self._cruise_path()
        args = ["--tasks", p] + (["--tasks-once"] if once else [])
        if getattr(sys, "frozen", False):
            return [sys.executable] + args
        return [sys.executable, os.path.abspath(__file__)] + args

    def _cruise_spawn(self, once=False):
        p = self._cruise_path()
        if not os.path.isfile(p):
            messagebox.showwarning("缺少任务文件", "请先选择或生成 tasks.json")
            return None
        try:
            kw = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if os.name == "nt":
                kw["creationflags"] = 0x08000000
            proc = subprocess.Popen(self._cruise_cmd(once), **kw)
            return proc
        except Exception as e:
            messagebox.showerror("启动失败", str(e))
            return None

    def _cruise_start(self):
        if self._cruise_proc and self._cruise_proc.poll() is None:
            return
        proc = self._cruise_spawn(once=False)
        if not proc:
            return
        self._cruise_proc = proc
        self.btn_cruise_start.configure(state="disabled")
        self.btn_cruise_stop.configure(state="normal")
        self.lbl_cruise.configure(
            text=tr("后台巡航运行中（PID %s），日志：cybercensus_cruise.log")
                 % proc.pid, text_color=GREEN)
        self._cruise_reload()

    def _cruise_stop(self):
        if self._cruise_proc and self._cruise_proc.poll() is None:
            try:
                self._cruise_proc.terminate()
            except Exception:
                pass
        self._cruise_proc = None
        self.btn_cruise_start.configure(state="normal")
        self.btn_cruise_stop.configure(state="disabled")
        self.lbl_cruise.configure(text=tr("后台巡航已停止"), text_color=GRAY)

    def _cruise_once(self):
        proc = self._cruise_spawn(once=True)
        if proc:
            self.lbl_cruise.configure(
                text=tr("正在执行本轮到期任务（PID %s）…") % proc.pid,
                text_color=ACCENT)

    def _cruise_poll(self):
        if self._cruise_proc and self._cruise_proc.poll() is not None:
            rc = self._cruise_proc.poll()
            self._cruise_proc = None
            self.btn_cruise_start.configure(state="normal")
            self.btn_cruise_stop.configure(state="disabled")
            self.lbl_cruise.configure(
                text=tr("后台巡航已退出（rc=%s）") % rc, text_color=GRAY)
            self._cruise_reload()
        self.after(3000, self._cruise_poll)

    # ---- 表格样式 ----
    def _style_treeview(self):
        """给 ttk.Treeview 套当前主题样式（CTk 不带表格控件，嵌入原生 Treeview）。"""
        import tkinter.ttk as ttk
        bg, fg, head, sel = TREE_BG, TREE_FG, TREE_HEAD, TREE_SEL
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Treeview", background=bg, foreground=fg, fieldbackground=bg,
                        rowheight=28, borderwidth=0, font=("", 12))
        style.configure("Treeview.Heading", background=head, foreground=fg,
                        relief="flat", font=("", 12, "bold"))
        style.map("Treeview", background=[("selected", sel)],
                  foreground=[("selected", "#ffffff" if sel == TREE_SEL and BG[0] == "#"
                               else fg)])
        style.map("Treeview.Heading", background=[("active", head)])

    # ---- 主题切换（启动时恢复用；运行时切换走 _on_theme_change 重建） ----
    def _set_theme(self, name):
        self._theme_name = name
        apply_theme(name)
        t = THEMES[name]
        try:
            ctk.set_appearance_mode("dark" if not t["TITLEBAR"] else "light")
        except Exception:
            pass
        try:
            self.configure(fg_color=BG)
            self._header.configure(fg_color=HEADER_BG)
            self._sidebar.configure(fg_color=PANEL)
        except Exception:
            pass
        self._style_treeview()
        self._apply_log_palette("dark")
        self._select_mode(self._mode)
        self._apply_card_styles()
        self._render_assets()

    def _on_tab_change(self):
        pass   # 预留：点击标签页时的钩子

    # ---- 结果区高度拖拽 ----
    def _grip_start(self, event, grip):
        self._grip_y = event.y_root
        self._grip_h = None   # 基线=当前请求高度
        self._grip_applied = -10**9
        try:
            if grip is not None:
                grip.configure(fg_color=ACCENT)
        except Exception:
            pass

    def _grip_drag(self, event):
        if self._grip_y is None:
            return
        dy = event.y_root - self._grip_y
        self._grip_y = event.y_root
        # 跟踪请求值（winfo_height 异步，直接读会拿到旧值）
        h = getattr(self, "_grip_h", None)
        if h is None:
            h = self.tabview.cget("height")
        h = max(180, min(max(300, self.winfo_height() - 340), h + dy))
        self._grip_h = h   # 基线始终累计（否则节流跳过的 dy 全丢）
        # 节流：距上次实际应用 >=10px 才重绘（CTkTabview configure 全量
        # 重绘很贵；累计值在松手/越过阈值时一次性应用）
        if abs(h - getattr(self, "_grip_applied", -10**9)) < 10:
            return
        self._grip_applied = h
        self.tabview.configure(height=h)

    def _grip_release(self, event=None):
        # 松手时把节流累积的最后一段应用掉（避免停在半截）
        h = getattr(self, "_grip_h", None)
        if h is not None and h != getattr(self, "_grip_applied", None):
            try:
                self.tabview.configure(height=h)
            except Exception:
                pass
        self._grip_y = None
        try:
            for w in self.tabview.master.winfo_children():
                if getattr(w, "_is_grip", False):
                    w.configure(fg_color=STROKE)
        except Exception:
            pass

    def _grip_hover_hint(self):
        try:
            grip = self.tabview.master.winfo_children()[0]
        except Exception:
            return
        # 悬停变亮提示可拖（Accent 在按下时）
        grip.bind("<Enter>", lambda e: grip.configure(fg_color=ACCENT_HOVER)
                  if self._grip_y is None else None)
        grip.bind("<Leave>", lambda e: grip.configure(fg_color=STROKE)
                  if self._grip_y is None else None)

    def _bind_card(self, widget, kind):
        """卡片及其子控件都可点击（Tk 子控件不会把点击冒泡给父容器）。"""
        try:
            widget.configure(cursor="hand2")
        except Exception:
            pass
        widget.bind("<Button-1>", lambda *a, k=kind: self._toggle_filter(k))
        for child in widget.winfo_children():
            self._bind_card(child, kind)

    def _toggle_filter(self, kind):
        """点卡片只看该类资产；再点同一个卡片恢复全部。"""
        if not self._last_engine:
            return
        self._asset_filter = None if self._asset_filter == kind else kind
        self.tabview.set(tr("资产列表"))
        self._apply_card_styles()
        self._render_assets()

    def _apply_card_styles(self):
        """选中卡片：信号线（左缘 2px 品牌色）+ 微亮底，不整块填充。"""
        for kind, (fr, color) in getattr(self, "_card_frames", {}).items():
            selected = (self._asset_filter == kind)
            try:
                fr.configure(border_color=color if selected else STROKE,
                             border_width=1,
                             fg_color=CARD_HI if selected else CARD)
            except Exception:
                pass

    def _update_cards(self):
        counts = {"确认": 0, "疑似": 0, "存疑": 0}
        eng = self._last_engine
        if eng:
            for a in eng.assets.values():
                counts[a.confidence] = counts.get(a.confidence, 0) + 1
        self.card_confirmed.configure(text=str(counts["确认"]))
        self.card_suspect.configure(text=str(counts["疑似"]))
        self.card_rejected.configure(text=str(counts["存疑"]))
        total = sum(counts.values())
        if self._asset_filter:
            shown = counts.get(self._asset_filter, 0)
            self.lbl_filter.configure(
                text=tr("仅显示：%s（%d / 共 %d）· 再次点击卡片恢复全部")
                     % (self._asset_filter, shown, total), text_color=ACCENT)
        else:
            self.lbl_filter.configure(
                text=tr("显示全部 %d 个资产 · 点击卡片筛选；再次点击取消 · 双击资产行可人工复核")
                     % total, text_color=GRAY)
        return counts

    @staticmethod
    def _sel_key(a):
        return "%s|%s" % (a.host or a.ip or "", a.port or "")

    def _asset_url(self, a):
        host = a.host or a.ip or ""
        if not host:
            return ""
        scheme = a.scheme or ("https" if str(a.port) in ("443", "8443", "9443")
                              else "http")
        try:
            port = int(a.port or (443 if scheme == "https" else 80))
        except Exception:
            port = 443 if scheme == "https" else 80
        default = (scheme == "https" and port == 443) or (
            scheme == "http" and port == 80)
        return "%s://%s%s" % (scheme, host, "" if default else ":%s" % port)

    def _visible_assets(self):
        eng = self._last_engine
        if not eng:
            return []
        q = (self.var_asset_search.get() or "").strip().lower()
        items = [a for a in eng.assets.values()
                 if self._asset_filter is None or a.confidence == self._asset_filter]
        if q:
            items = [a for a in items
                     if q in (a.host or "").lower() or q in (a.ip or "").lower()
                     or q in (a.title or "").lower()]
        order = {"确认": 0, "疑似": 1, "存疑": 2}
        col = self._sort_col
        if col and col != "选":
            if col == "分类":
                key = lambda a: (order.get(a.confidence, 3), a.host or "")
            elif col == "主机":
                key = lambda a: (a.host or a.ip or "").lower()
            elif col == "IP":
                key = lambda a: a.ip or ""
            elif col == "端口":
                key = lambda a: int(a.port or 0)
            elif col == "标题":
                key = lambda a: (a.title or "").lower()
            elif col == "敏感发现":
                key = lambda a: len(a.findings)
            elif col == "归属说明":
                key = lambda a: (cybercensus.plain_evidence(a.evidence) or "").lower()
            else:
                key = lambda a: (order.get(a.confidence, 3), a.host or "")
            items.sort(key=key, reverse=self._sort_rev)
        else:
            items.sort(key=lambda a: (order.get(a.confidence, 3),
                                      a.host or a.ip or "", str(a.port or "")))
        return items

    def _render_assets(self):
        """按当前筛选/搜索/排序状态重绘表格。"""
        self.tree.delete(*self.tree.get_children())
        self._asset_by_iid = {}
        eng = self._last_engine
        if not eng:
            self._update_cards()
            return
        tag_map = {"确认": "confirmed", "疑似": "suspect", "存疑": "unknown"}
        items = self._visible_assets()
        for i, a in enumerate(items):
            plain = cybercensus.plain_evidence(a.evidence, max_items=2) or ""
            if a.confidence == "存疑" and a.reject_reason:
                plain = (plain + "；" if plain else "") + "剔除原因：" + a.reject_reason
            plain = plain or "—"
            findings = "、".join(sorted(f.split("|", 1)[-1] for f in a.findings))
            iid = "row%d" % i
            checked = self._sel_key(a) in self._checked
            self.tree.insert("", "end", iid=iid, values=(
                "☑" if checked else "☐",
                a.confidence, a.host or a.ip or "", a.ip or "", str(a.port or ""),
                a.title or "", findings, plain,
                getattr(a, "cloud", "") or ""),
                tags=(tag_map.get(a.confidence, "unknown"),))
            self._asset_by_iid[iid] = a
        self._update_cards()
        self._update_sel_label()

    def _update_sel_label(self):
        n = sum(1 for a in (self._last_engine.assets.values()
                            if self._last_engine else [])
                if self._sel_key(a) in self._checked)
        try:
            self.lbl_sel.configure(
                text=tr("已选 %d") % n, text_color=ACCENT if n else GRAY)
            vis = self._visible_assets()
            all_on = bool(vis) and all(self._sel_key(a) in self._checked
                                       for a in vis)
            self.btn_select_all.configure(
                text=tr("☑ 取消全选") if all_on else tr("☐ 全选"))
        except Exception:
            pass

    def _populate_table(self, eng):
        """把引擎结果填进资产表格（完成扫描后调用）。"""
        self._last_engine = eng
        self._render_assets()

    def _toggle_one(self, a):
        k = self._sel_key(a)
        if k in self._checked:
            self._checked.discard(k)
        else:
            self._checked.add(k)
        self._update_sel_label()

    def _on_tree_click(self, event):
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        a = self._asset_by_iid.get(iid)
        if not a:
            return
        self._toggle_one(a)
        try:
            vals = list(self.tree.item(iid, "values"))
            vals[0] = "☑" if self._sel_key(a) in self._checked else "☐"
            self.tree.item(iid, values=vals)
        except Exception:
            self._render_assets()
        return "break"

    def _on_tree_right(self, event):
        iid = self.tree.identify_row(event.y)
        a = self._asset_by_iid.get(iid)
        if not a:
            return
        if iid not in self.tree.selection():
            self.tree.selection_set(iid)
        m = Menu(self, tearoff=0)
        m.add_command(label="查看详情 / 人工复核",
                      command=lambda: self._show_asset_detail(a))
        m.add_separator()
        m.add_command(label="标记为确认",
                      command=lambda: self._bulk_mark("确认"))
        m.add_command(label="标记为疑似",
                      command=lambda: self._bulk_mark("疑似"))
        m.add_command(label="标记为存疑（剔除）",
                      command=lambda: self._bulk_mark("存疑"))
        m.add_separator()
        m.add_command(label="复制 URL",
                      command=lambda: self._copy_selected("url"))
        m.add_command(label="复制主机",
                      command=lambda: self._copy_selected("host"))
        try:
            m.tk_popup(event.x_root, event.y_root)
        finally:
            m.grab_release()

    def _toggle_select_all(self):
        items = self._visible_assets()
        if not items:
            return
        all_on = all(self._sel_key(a) in self._checked for a in items)
        for a in items:
            k = self._sel_key(a)
            if all_on:
                self._checked.discard(k)
            else:
                self._checked.add(k)
        self._render_assets()

    def _on_select_all_key(self, event):
        self._toggle_select_all()
        return "break"

    def _selected_assets(self):
        eng = self._last_engine
        if not eng:
            return []
        sel = [a for a in eng.assets.values()
               if self._sel_key(a) in self._checked]
        if not sel:
            # 兼容：没勾选时用表格里的高亮行
            sel = [self._asset_by_iid[i] for i in self.tree.selection()
                   if i in self._asset_by_iid]
        sel.sort(key=lambda a: (a.host or a.ip or "", str(a.port or "")))
        return sel

    def _bulk_mark(self, new):
        items = self._selected_assets()
        if not items:
            messagebox.showinfo("未选择", "请先勾选资产（表格第一列）或选中表格行。")
            return
        changed = 0
        for a in items:
            old = a.confidence
            if old == new:
                continue
            a.confidence = new
            a.evidence = [e for e in a.evidence if not e.startswith("人工复核|")]
            a.evidence.append("人工复核|批量 %s→%s" % (old, new))
            if new != "存疑":
                a.reject_reason = ""
            changed += 1
        self._append_log("批量人工复核：%d 个资产 → %s（共选中 %d 个）"
                         % (changed, new, len(items)), "!")
        self._render_assets()

    def _copy_selected(self, mode="url"):
        items = self._selected_assets()
        if not items:
            messagebox.showinfo("未选择", "请先勾选资产（表格第一列）或选中表格行。")
            return
        lines = []
        for a in items:
            if mode == "host":
                v = a.host or a.ip or ""
                if a.port and v and ":" not in v:
                    v = "%s:%s" % (v, a.port)
            else:
                v = self._asset_url(a)
            if v and v not in lines:
                lines.append(v)
        if not lines:
            messagebox.showinfo("没有可复制内容", "选中资产没有可用的主机/URL。")
            return
        try:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))
            self.update_idletasks()
        except Exception as e:
            messagebox.showerror("复制失败", str(e))
            return
        self._append_log("已复制 %d 条%s到剪贴板" %
                         (len(lines), "URL" if mode != "host" else "主机"), "+")
        self._set_status("● 已复制 %d 条" % len(lines), GREEN)

    def _export_selected(self):
        items = self._selected_assets()
        if not items:
            messagebox.showinfo("未选择", "请先勾选资产或选中表格行。")
            return
        path = filedialog.asksaveasfilename(
            title="导出选中资产", defaultextension=".csv",
            initialfile="cybercensus_selected.csv",
            filetypes=[("CSV", "*.csv"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["分类", "主机", "IP", "端口", "协议", "标题",
                            "URL", "归属说明", "证据"])
                for a in items:
                    w.writerow([
                        a.confidence, a.host or "", a.ip or "", a.port or "",
                        a.scheme or "", a.title or "", self._asset_url(a),
                        cybercensus.plain_evidence(a.evidence, max_items=5),
                        ";".join(a.evidence)])
        except Exception as e:
            messagebox.showerror("导出失败", str(e))
            return
        self._append_log("已导出选中资产 %d 条：%s" % (len(items), path), "+")
        self._set_status("● 已导出选中资产", GREEN)

    def _sort_by(self, col):
        if col == "选":
            return
        if self._sort_col == col:
            self._sort_rev = not self._sort_rev
        else:
            self._sort_col = col
            self._sort_rev = False
        # 表头箭头提示
        arrow = " ▼" if self._sort_rev else " ▲"
        for c in self.tree["columns"]:
            base = c
            try:
                self.tree.heading(c, text=base + (arrow if c == col else ""))
            except Exception:
                pass
        self._render_assets()

    def _on_tree_double(self, event):
        if self.tree.identify_column(event.x) == "#1":
            return          # 双击勾选列不打开详情
        iid = self.tree.identify_row(event.y)
        a = self._asset_by_iid.get(iid)
        if a is not None:
            self._show_asset_detail(a)

    def _show_asset_detail(self, a):
        """资产详情 + 人工复核改判（剔除/疑似/存疑可互相调整）。"""
        win = ctk.CTkToplevel(self)
        win.title("资产详情 / 人工复核")
        win.geometry("820x640")
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.transient(self)
        win.after(250, lambda: win.grab_set())
        txt = ctk.CTkTextbox(win, fg_color=TREE_BG, text_color=TEXT,
                             font=self.f_mono_sm, corner_radius=8,
                             border_width=1, border_color=STROKE)
        txt.pack(fill="both", expand=True, padx=16, pady=(14, 8))

        def show(msg):
            txt.insert("end", msg + "\n")
            txt.see("end")

        def refresh():
            txt.delete("1.0", "end")
            show("// ASSET DETAIL  ·  双击行查看 / 人工改判")
            show("")
            for label, value in (
                    ("当前分类", a.confidence),
                    ("主机", a.host or ""), ("IP", a.ip or ""),
                    ("端口/协议", "%s / %s" % (a.port or "", a.scheme or "")),
                    ("状态", a.status or ""), ("标题", a.title or ""),
                    ("服务器", a.server or ""), ("技术栈", a.tech or ""),
                    ("证书 O=", a.cert_org or ""),
                    ("RDAP 注册人", a.rdap_org or ""),
                    ("备案号", a.beian or ""), ("信用代码", a.credit_code or ""),
                    ("网站标识码", a.site_code or ""),
                    ("公安备案", a.police_beian or ""),
                    ("ASN", ("%s %s" % (a.asn or "", a.asn_org or "")).strip()),
                    ("邮箱", "、".join(sorted(a.emails)) or ""),
                    ("电话", "、".join(sorted(a.phones)) or ""),
                    ("页脚单位", "、".join(sorted(a.authorities)) or ""),
                    ("统计/像素", "、".join(sorted(a.trackings)) or ""),
                    ("注册号", "、".join(sorted(a.registry_ids)) or ""),
                    ("来源", "、".join(sorted(a.source)) or ""),
                    ("剔除原因", a.reject_reason or "")):
                if value:
                    show("%-10s %s" % (label + "：", value))
            show("")
            show("证据：")
            for ev in (a.evidence or []):
                show("  " + ev)
            if not a.evidence:
                show("  （无）")
            show("")
            show("提示：人工改判只影响本次结果与随后导出的报告；重新扫描会重新自动分级。")

        refresh()

        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 14))

        def mark(new):
            old = a.confidence
            if new == old:
                return
            a.confidence = new
            a.evidence = [e for e in a.evidence if not e.startswith("人工复核|")]
            a.evidence.append("人工复核|%s→%s" % (old, new))
            if new != "存疑":
                a.reject_reason = ""
            self._append_log("人工复核: %s  %s → %s"
                             % (a.host or a.ip, old, new), "!")
            self._render_assets()
            refresh()

        ctk.CTkLabel(row, text=tr("人工改判："), font=self.f_mono_sm,
                     text_color=GRAY).pack(side="left")
        for label, val, color in ((tr("确认"), "确认", GREEN),
                                  (tr("疑似"), "疑似", ORANGE),
                                  (tr("存疑/剔除"), "存疑", GRAY)):
            ctk.CTkButton(row, text=label, width=96, height=30, corner_radius=7,
                          fg_color="transparent", border_width=1,
                          border_color=color, text_color=color,
                          hover_color=CARD_HI,
                          command=lambda v=val: mark(v)
                          ).pack(side="left", padx=(6, 0))
        ctk.CTkButton(row, text=tr("关闭"), width=80, height=30, corner_radius=7,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=GRAY, hover_color=CARD_HI,
                      command=win.destroy).pack(side="right")

    def _populate_apps(self, eng):
        """把 App Store 发现的应用填进 APP 标签页。"""
        self.tree_apps.delete(*self.tree_apps.get_children())
        for track, seller, bundle, reason in getattr(eng, "apps", []) or []:
            self.tree_apps.insert("", "end",
                                  values=(track, seller, bundle, reason))

    def _populate_breakdown(self, eng):
        """填充分类总览标签页（按资产类型 + 来源贡献汇总）。"""
        try:
            groups = {"确认": [], "疑似": [], "存疑": []}
            for a in eng.assets.values():
                groups.setdefault(a.confidence, groups["存疑"]).append(a)
            md = eng._md_asset_breakdown(groups)
            src = eng._md_source_stats()
            text = md + ("\n\n" + src if src else "")
            self.txt_breakdown.configure(state="normal")
            self.txt_breakdown.delete("1.0", "end")
            self.txt_breakdown.insert("end", text)
            self.txt_breakdown.configure(state="disabled")
        except Exception as e:
            self._append_log("分类汇总生成失败：%s" % str(e)[:120], "!")

    def _apply_log_palette(self, mode):
        pal = dict(LOG_PALETTE[mode])
        pal["norm"] = LOG_NORM     # 跟随主题
        for tag, color in pal.items():
            try:
                self.txt_log.tag_config(tag, foreground=color)
            except Exception:
                pass    # 旧版 CTkTextbox 无 tag 支持，纯色输出

    # ---- 目标解析预览 ----
    def _preview_target(self):
        text = self.ent_target.get()
        if not text.strip():
            self.lbl_preview.configure(text=tr("AUTO-DETECT · 自动识别输入类型…"),
                                       text_color=GRAY)
            return
        names, domains, ips, errors = parse_targets(text)
        if errors:
            self.lbl_preview.configure(text=errors[0], text_color=RED)
            return
        parts = []
        if names:
            parts.append(tr("名称×%d") % len(names))
        if domains:
            parts.append(tr("域名×%d") % len(domains))
        if ips:
            parts.append(tr("IP×%d") % len(ips))
        self.lbl_preview.configure(
            text=tr("识别：") + "、".join(parts)
            + (tr("（已授权主动扫描时才探测 IP 段）") if ips else ""),
            text_color=GREEN)

    # ---- 平台可用性 ----
    def _refresh_platforms(self):
        cfg = prov_layer.load_config(CONFIG_PATH)
        enabled = set(prov_layer.available_providers(cfg))
        for name, label in PLATFORM_LABELS:
            sw = self.sw_platforms[name]
            if name in enabled:
                sw.configure(text=tr(label), state="normal")
                self.var_platforms[name].set(True)
            else:
                sw.configure(text=tr(label) + tr("（未配Key）"), state="disabled")
                self.var_platforms[name].set(False)

    # ---- 输出目录浏览 ----
    def _browse_out(self):
        d = filedialog.askdirectory(initialdir=BASE_DIR, title="选择输出目录")
        if d:
            self.var_out.set(d)

    # ---- APP / 小程序包选择（本地静态分析）----
    def _pick_packages(self):
        paths = filedialog.askopenfilenames(
            title="选择 APK / 小程序包（可多选）",
            filetypes=[("APP 包", "*.apk *.wxapkg *.ap"), ("所有文件", "*.*")])
        if paths:
            self.var_packages.set(";".join(paths))

    def _pick_package_dir(self):
        d = filedialog.askdirectory(title="选择包含 APK / .wxapkg 的目录")
        if d:
            cur = self.var_packages.get().strip()
            self.var_packages.set((cur + ";" if cur else "") + d)

    def _pick_ports_file(self):
        p = filedialog.askopenfilename(
            title="选择端口字典（每行/逗号分隔，支持 8000-8100）",
            filetypes=[("文本文件", "*.txt *.lst *.csv"), ("所有文件", "*.*")])
        if p:
            self.var_ports_file.set(p)

    def _pick_scope_file(self):
        p = filedialog.askopenfilename(
            title="选择资产范围文件（每行一个 URL/域名/IP）",
            filetypes=[("文本文件", "*.txt *.csv *.list"), ("所有文件", "*.*")])
        if p:
            self.var_scope_file.set(p)

    def _pick_intel(self):
        p = filedialog.askopenfilename(
            title="选择外部模型/子 agent 产出的理解结果 JSON",
            filetypes=[("JSON", "*.json"), ("所有文件", "*.*")])
        if p:
            self.var_intel.set(p)

    # ---- 首次启动条款确认 ----
    def _open_terms(self):
        if os.path.isfile(TERMS_PATH):
            try:
                os.startfile(TERMS_PATH)   # noqa: S606
                return
            except Exception:
                pass
        webbrowser.open(TERMS_URL)

    def _check_terms(self):
        if os.path.isfile(TERMS_ACCEPTED):
            return
        win = ctk.CTkToplevel(self)
        win.title(tr("使用条款确认 · CyberCensus"))
        win.geometry("640x520")
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.transient(self)
        win.protocol("WM_DELETE_WINDOW", self.destroy)
        win.after(300, lambda: win.grab_set())

        ctk.CTkLabel(win, text=tr("// 使用前请确认"), font=self.f_mono,
                     text_color=ACCENT, anchor="w").pack(fill="x", padx=20, pady=(16, 4))
        ctk.CTkLabel(win, text=tr("CyberCensus 仅限自有资产或已获明确书面授权的目标使用"),
                     font=ctk.CTkFont(size=15, weight="bold"),
                     text_color=TEXT, anchor="w").pack(fill="x", padx=20)

        txt = ctk.CTkTextbox(win, fg_color=TREE_BG, text_color=TEXT,
                             font=self.f_mono_sm, corner_radius=8,
                             border_width=1, border_color=STROKE)
        txt.pack(fill="both", expand=True, padx=20, pady=12)
        txt.insert("end",
                   "使用本工具前，请确认：\n\n"
                   "1. 你只对本人拥有所有权的资产，或已取得资产所有者明确、"
                   "书面、可追溯授权的目标进行测绘、扫描或探测；\n"
                   "2. 你已阅读并同意 TERMS.md 中的使用条款与免责声明；\n"
                   "3. 你不得将本工具用于未授权扫描、非法入侵、拒绝服务、"
                   "弱口令爆破、验证码/风控绕过、数据窃取、恶意代码传播等行为；\n"
                   "4. 主动扫描会真实访问目标，请自行控制范围、并发与时间窗口，"
                   "并自行承担合规与操作风险。\n\n"
                   "完整条款：TERMS.md（随程序附带，也可点击下方按钮打开）\n"
                   "项目地址：https://github.com/Zerdon-me/CyberCensus\n")
        txt.configure(state="disabled")

        var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(win, text=tr("我已阅读并同意 TERMS.md，且仅对自有或已获书面授权的目标使用"),
                        variable=var, font=self.f_body,
                        fg_color=ACCENT, hover_color=ACCENT_HOVER
                        ).pack(anchor="w", padx=22, pady=(0, 8))

        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 16))
        ctk.CTkButton(row, text=tr("阅读完整条款"), width=120,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=TEXT, hover_color=CARD_HI,
                      command=self._open_terms).pack(side="left")
        ctk.CTkButton(row, text=tr("退出"), width=80,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=GRAY, hover_color=CARD_HI,
                      command=self.destroy).pack(side="right")
        btn = ctk.CTkButton(row, text=tr("同意并继续"), width=120,
                            fg_color=ACCENT, text_color=ON_ACCENT,
                            hover_color=ACCENT_HOVER, state="disabled",
                            command=lambda: self._accept_terms(win))
        btn.pack(side="right", padx=8)
        var.trace_add("write", lambda *_: btn.configure(
            state="normal" if var.get() else "disabled"))

    def _accept_terms(self, win):
        try:
            with open(TERMS_ACCEPTED, "w", encoding="utf-8") as f:
                f.write("accepted %s\n" % cybercensus.__version__)
        except Exception:
            pass
        try:
            win.grab_release()
        except Exception:
            pass
        win.destroy()
        self._append_log("已确认使用条款（仅限自有或已获书面授权的目标）", "+")

    # ---- 关于 ----
    # ---- 检查更新（GitHub 主源，GitCode 镜像兜底；发现新版可一键下载） ----
    def _toplevel_icon(self, win):
        """Toplevel 窗口统一设置新 Logo（CTk 子窗口不会继承 iconbitmap）。"""
        try:
            ico = os.path.join(BASE_DIR, "docs", "logo.ico")
            if os.path.exists(ico):
                win.after(10, lambda: win.iconbitmap(ico))
        except Exception:
            pass

    def _open_update_check(self):
        win = ctk.CTkToplevel(self)
        win.title(tr("检查更新 · CyberCensus"))
        win.geometry("660x560")
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.transient(self)
        self._toplevel_icon(win)
        win.after(250, lambda: win.grab_set())

        head = ctk.CTkFrame(win, fg_color="transparent")
        head.pack(fill="x", padx=18, pady=(14, 4))
        ctk.CTkLabel(head, text=tr("// UPDATE  ·  检查更新"),
                     font=self.f_mono, text_color=ACCENT).pack(anchor="w")
        lbl_cur = ctk.CTkLabel(
            head, text=tr("当前版本：v%s") % cybercensus.__version__,
            font=self.f_mono_sm, text_color=GRAY, anchor="w")
        lbl_cur.pack(anchor="w")
        lbl_state = ctk.CTkLabel(win, text=tr("正在检查新版本…"),
                                 font=self.f_body, text_color=GRAY, anchor="w")
        lbl_state.pack(fill="x", padx=18)
        bar = ctk.CTkProgressBar(win, height=6, corner_radius=3,
                                 progress_color=ACCENT, fg_color=CARD)
        bar.set(0)
        bar.pack(fill="x", padx=18, pady=(4, 0))
        lbl_dl = ctk.CTkLabel(win, text="", font=self.f_mono_sm,
                              text_color=GRAY, anchor="w")
        lbl_dl.pack(fill="x", padx=18)

        txt = ctk.CTkTextbox(win, fg_color=TREE_BG, text_color=TEXT,
                             font=self.f_mono_sm, corner_radius=8,
                             border_width=1, border_color=STROKE, height=230)
        txt.pack(fill="both", expand=True, padx=18, pady=(8, 4))
        txt.insert("end", tr("发行说明将显示在这里。") + "\n")
        txt.configure(state="disabled")

        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(4, 14))

        def out(msg):
            try:
                lbl_dl.configure(text=msg)
            except Exception:
                pass

        def open_page(url):
            webbrowser.open(url)

        def download(url, dest, sums_urls, install, new_ver):
            """下载发行包（镜像自动切换）→ SHA256 校验 → 可选自动安装重启。"""
            tmp = dest + ".part"
            for i, u in enumerate(url):
                try:
                    req = urllib.request.Request(u, headers={"User-Agent": "CyberCensus"})
                    with urllib.request.urlopen(req, timeout=60) as r, \
                            open(tmp, "wb") as f:
                        total = int(r.headers.get("Content-Length") or 0)
                        got = 0
                        while True:
                            chunk = r.read(1 << 20)
                            if not chunk:
                                break
                            f.write(chunk)
                            got += len(chunk)
                            if total:
                                bar.set(min(1.0, got / total))
                                out(tr("下载中 %.1f MB / %.1f MB")
                                    % (got / 1048576.0, total / 1048576.0))
                            else:
                                out(tr("已下载 %.1f MB") % (got / 1048576.0))
                    os.replace(tmp, dest)
                    break
                except Exception as e:
                    out(tr("镜像 %d 失败（%s），切换下一个…")
                        % (i + 1, str(e)[:60]))
            else:
                try:
                    os.path.exists(tmp) and os.remove(tmp)
                except Exception:
                    pass
                out(tr("下载失败：所有镜像均不可达，请前往发行页手动下载。"))
                win.after(0, lambda: btn_auto.configure(state="normal"))
                return
            # SHA256 校验（SHA256SUMS.txt 任一镜像可达即验）
            out(tr("已下载，正在校验 SHA256…"))
            sums_ok = None
            for su in (sums_urls or []):
                try:
                    req = urllib.request.Request(su, headers={"User-Agent": "CyberCensus"})
                    with urllib.request.urlopen(req, timeout=30) as r:
                        sums_ok = cybercensus.verify_sha256_sums(
                            dest, r.read().decode("utf-8", "replace"))
                    if sums_ok is not None:
                        break
                except Exception:
                    continue
            if sums_ok is False:
                try:
                    os.remove(dest)
                except Exception:
                    pass
                out(tr("校验失败：文件哈希与官方 SHA256SUMS 不符，已删除，请重试。"))
                win.after(0, lambda: btn_auto.configure(state="normal"))
                return
            msg = tr("✓ SHA256 校验通过") if sums_ok is True else \
                tr("⚠ 未取得校验和（跳过校验）")
            btn_folder.configure(state="normal")
            self._last_update_file = dest
            if not install:
                out(msg + "  " + tr("已保存：%s") % dest)
                win.after(0, lambda: btn_auto.configure(state="normal"))
                return
            # 一键更新：生成 update.bat（等旧进程退出→整目录替换→重启新版）
            out(msg + "  " + tr("正在准备安装…"))
            exe_now = (sys.executable if getattr(sys, "frozen", False)
                       else os.path.join(BASE_DIR, "CyberCensus.exe"))
            ok, rmsg = cybercensus.apply_windows_update(dest, exe_now)
            if not ok:
                out(tr("安装准备失败：%s") % rmsg)
                win.after(0, lambda: btn_auto.configure(state="normal"))
                return
            out(tr("✓ 准备完成，正在重启到 v%s…（窗口即将关闭）") % new_ver)
            try:
                subprocess.Popen(["cmd", "/c", rmsg],
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except Exception:
                subprocess.Popen(["cmd", "/c", rmsg])
            win.after(600, self.destroy)   # 给日志一拍刷新时间
            self.after(1200, self.destroy)

        btn_auto = ctk.CTkButton(row, text=tr("⚡ 一键更新并重启"), width=170,
                                 height=34, state="disabled",
                                 fg_color=GREEN, hover_color="#3aa26f",
                                 text_color=ON_ACCENT,
                                 font=ctk.CTkFont(size=13, weight="bold"),
                                 command=lambda: None)
        btn_auto.pack(side="left")
        btn_page = ctk.CTkButton(row, text=tr("🌐 前往发行页"), width=110,
                                 state="disabled",
                                 command=lambda: open_page(
                                     getattr(self, "_update_page", "")
                                     or "https://github.com/Zerdon-me/CyberCensus/releases"))
        btn_page.pack(side="left", padx=(8, 0))
        btn_dl = ctk.CTkButton(row, text=tr("⬇ 仅下载完整包"), width=130,
                               state="disabled", command=lambda: None)
        btn_dl.pack(side="left", padx=8)
        btn_folder = ctk.CTkButton(row, text=tr("📁 打开所在文件夹"), width=140,
                                   state="disabled", command=lambda: self._open_update_folder())
        btn_folder.pack(side="left")
        ctk.CTkButton(row, text=tr("关闭"), width=80,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=GRAY, hover_color=CARD_HI,
                      command=win.destroy).pack(side="right")

        def on_check(rel):
            try:
                if rel is None:
                    lbl_state.configure(text=tr("检查失败：网络不可达或源限流，稍后再试。"),
                                        text_color=ORANGE)
                    return
                cur = cybercensus.__version__
                cmp = cybercensus.compare_versions(rel["version"], cur)
                self._update_page = rel.get("page") or ""
                btn_page.configure(state="normal")
                txt.configure(state="normal")
                txt.delete("1.0", "end")
                txt.insert("end", rel.get("notes") or "")
                txt.configure(state="disabled")
                if cmp > 0:
                    lbl_state.configure(
                        text=tr("发现新版本 v%s（当前 v%s）")
                        % (rel["version"], cur), text_color=GREEN)
                    pkgs = rel.get("packages") or {}
                    mirrors = cybercensus.package_mirrors(pkgs, "CyberCensus-win64.zip")
                    if not mirrors:
                        mirrors = cybercensus.package_mirrors(pkgs, "CyberCensus-win32.zip")
                    if not mirrors:
                        mirrors = cybercensus.package_mirrors(pkgs, "linux")
                    if mirrors:
                        sums = cybercensus.package_mirrors(pkgs, "SHA256SUMS.txt") or \
                            cybercensus.package_mirrors(pkgs, "SHA256SUMS-win64.txt")
                        name = (mirrors[0].split("?")[0].rsplit("/", 1)[-1]
                                or "CyberCensus-release.zip")
                        dest = os.path.join(self._update_dir(), name)
                        def go(install):
                            btn_auto.configure(state="disabled")
                            btn_dl.configure(state="disabled")
                            threading.Thread(
                                target=download,
                                args=(mirrors, dest, sums, install, rel["version"]),
                                daemon=True).start()
                        btn_dl.configure(state="normal", command=lambda: go(False))
                        btn_auto.configure(state="normal",
                                           command=lambda: go(True))
                    else:
                        lbl_state.configure(
                            text=tr("发现新版本 v%s（请前往发行页下载）")
                            % rel["version"], text_color=GREEN)
                else:
                    lbl_state.configure(text=tr("✓ 已是最新版本（v%s）") % cur,
                                        text_color=GREEN)
            except Exception:
                pass

        def check():
            try:
                rel = cybercensus.fetch_latest_release()
                win.after(0, lambda: on_check(rel))
            except Exception:
                pass   # 窗口已关闭时网络才返回——静默收场，不弹异常

        threading.Thread(target=check, daemon=True).start()

    def _update_dir(self):
        """下载目录：优先用户 Downloads，不可用回退程序目录。"""
        try:
            d = os.path.join(os.path.expanduser("~"), "Downloads")
            if os.path.isdir(d):
                return d
        except Exception:
            pass
        return BASE_DIR

    def _open_update_folder(self):
        path = getattr(self, "_last_update_file", "")
        if not path or not os.path.exists(path):
            return
        try:
            if sys.platform.startswith("win"):
                subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
            else:
                webbrowser.open("file://" + os.path.dirname(path))
        except Exception:
            pass

    def _open_about(self):
        win = ctk.CTkToplevel(self)
        win.title("关于 CyberCensus")
        win.geometry("560x460")
        win.configure(fg_color=BG)
        self._toplevel_icon(win)
        win.transient(self)
        self._toplevel_icon(win)
        win.after(250, lambda: win.grab_set())
        ctk.CTkLabel(win, text="CyberCensus", font=self.f_brand,
                     text_color=TEXT).pack(anchor="w", padx=24, pady=(20, 0))
        ctk.CTkLabel(win, text=tr("暴露面测绘工具 · v%s")
                     % cybercensus.__version__, font=self.f_body,
                     text_color=ACCENT).pack(anchor="w", padx=24, pady=(0, 10))
        for line in (
                tr("许可证：Apache-2.0"),
                tr("仅限自有资产或已获明确书面授权的目标使用。"),
                tr("默认被动优先；主动扫描会真实访问目标，请先确认授权。"),
                "项目：https://github.com/Zerdon-me/CyberCensus",
                tr("条款：TERMS.md（使用条款与免责声明）")):
            ctk.CTkLabel(win, text=line, font=self.f_mono_sm,
                         text_color=GRAY, wraplength=500, justify="left",
                         anchor="w").pack(fill="x", padx=24, pady=2)
        # 关联源清单（内置 + 可选）
        try:
            from pivots import PIVOT_REGISTRY
            rows = PIVOT_REGISTRY.describe()
        except Exception:
            rows = []
        ctk.CTkLabel(win, text=tr("关联源"), font=self.f_body, text_color=TEXT,
                     anchor="w").pack(fill="x", padx=24, pady=(10, 2))
        for name, label, status in rows[:10]:
            dot = "●" if status == "可用" else "○"
            color = GREEN if status == "可用" else GRAY
            ctk.CTkLabel(win, text="%s %s（%s）— %s" % (dot, label, name, status),
                         font=self.f_mono_sm, text_color=color,
                         anchor="w").pack(fill="x", padx=28, pady=1)
        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(16, 12))
        ctk.CTkButton(row, text=tr("打开 TERMS"), width=110,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=TEXT, hover_color=CARD_HI,
                      command=self._open_terms).pack(side="left")
        ctk.CTkButton(row, text=tr("打开 GitHub"), width=110,
                      fg_color="transparent", border_width=1, border_color=STROKE,
                      text_color=ACCENT, hover_color=CARD_HI,
                      command=lambda: webbrowser.open(
                          "https://github.com/Zerdon-me/CyberCensus")
                      ).pack(side="left", padx=8)
        ctk.CTkButton(row, text=tr("关闭"), width=80,
                      fg_color=ACCENT, text_color=ON_ACCENT,
                      hover_color=ACCENT_HOVER,
                      command=win.destroy).pack(side="right")

    # ---- Key 配置对话框 ----
    def _open_key_dialog(self):
        win = ctk.CTkToplevel(self)
        win.title("平台 API Key 配置（写入 config.json；环境变量优先于本文件）")
        win.geometry("580x560")
        win.resizable(False, False)
        win.after(300, lambda: win.grab_set())   # CTkToplevel 需等窗口显示后再 grab

        data = {}
        if os.path.isfile(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                data = {}
        for k in ("fofa", "zerozone", "hunter", "daydaymap",
                  "zoomeye", "quake", "shodan", "censys"):
            data.setdefault(k, {})

        fields = [
            ("FOFA 邮箱", "fofa", "email", False),
            ("FOFA Key", "fofa", "key", True),
            ("0.zone Key", "zerozone", "key", True),
            ("鹰图 Hunter Key", "hunter", "key", True),
            ("DayDayMap Key", "daydaymap", "key", True),
            ("ZoomEye Key", "zoomeye", "key", True),
            ("360 Quake Token", "quake", "key", True),
            ("Shodan Key", "shodan", "key", True),
            ("Censys API ID", "censys", "id", False),
            ("Censys Secret", "censys", "secret", True),
        ]
        entries = []
        for i, (label, sec, key, secret) in enumerate(fields):
            ctk.CTkLabel(win, text=label).grid(row=i, column=0, sticky="e",
                                               padx=(14, 6), pady=7)
            var = ctk.StringVar(value=str(data.get(sec, {}).get(key, "") or ""))
            ent = ctk.CTkEntry(win, textvariable=var, width=340, show="*" if secret else "")
            ent.grid(row=i, column=1, sticky="w", padx=(0, 10))
            entries.append((sec, key, var, ent))

        var_show = ctk.BooleanVar(value=False)

        def _toggle_show():
            show = "" if var_show.get() else "*"
            for sec, key, var, ent in entries:
                if ent.cget("show"):
                    ent.configure(show=show)

        ctk.CTkSwitch(win, text=tr("显示明文"), variable=var_show, command=_toggle_show
                      ).grid(row=len(fields), column=1, sticky="w")

        def _save():
            for sec, key, var, ent in entries:
                data.setdefault(sec, {})[key] = var.get().strip()
            try:
                with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
                    json.dump(data, fh, ensure_ascii=False, indent=2)
            except Exception as e:
                messagebox.showerror("保存失败", str(e), parent=win)
                return
            self._refresh_platforms()
            messagebox.showinfo("已保存", "config.json 已更新。", parent=win)
            win.destroy()

        frm = ctk.CTkFrame(win, fg_color="transparent")
        frm.grid(row=len(fields) + 1, column=0, columnspan=2, pady=(10, 4))
        ctk.CTkButton(frm, text=tr("保存"), width=100, command=_save).pack(side="left", padx=8)
        ctk.CTkButton(frm, text=tr("取消"), width=100, fg_color="gray40",
                      command=win.destroy).pack(side="left", padx=8)

    # ---- 开始/停止 ----
    def _pick_scope_list(self):
        """筛选器模式：选择待分类的资产清单文件（每行一个 URL/域名/IP）。"""
        p = filedialog.askopenfilename(
            title=tr("选择待分类的资产清单（每行一个 URL/域名/IP，支持 txt/csv/xlsx 导出文本）"),
            filetypes=[("文本/清单文件", "*.txt *.csv *.list *.log *.md *.json"),
                       ("所有文件", "*.*")])
        return p or ""

    def _run_scope_check_gui(self):
        """筛选器模式：后台分类清单，结果 CSV 弹提示 + 打开文件夹。"""
        args = argparse.Namespace(
            scope_file=self.var_scope_file.get().strip(),
            scope=[],
            out=os.path.abspath(self.var_out.get().strip() or "cybercensus_out"),
        )
        names, domains, _ips, _errs = parse_targets(self.ent_target.get())
        self.tabview.set(tr("运行日志"))
        self._append_log("筛选器模式：只分类清单，不扫描不触碰目标。", "#")
        self._append_log("判定基准：%s"
                         % ("、".join(sorted(domains)[:5]) or "（目标输入）"), "#")

    def _on_scope_check_done(self, path):
        self._append_log("筛选完成：%s" % path, "+")
        self._last_out_dir = os.path.dirname(path)
        self.btn_open_out.configure(state="normal")
        self._set_status("● 筛选完成", GREEN)
        try:
            messagebox.showinfo("筛选完成",
                                "分类结果已保存：\n%s\n\n共 %d 行；双击资产行或打开输出目录查看。"
                                % (path, sum(1 for _ in open(path, encoding="utf-8-sig")) - 1))
        except Exception:
            pass

    def _on_start(self):
        if self._worker and self._worker.is_alive():
            return
        names, domains, ips, errors = parse_targets(self.ent_target.get())
        if errors:
            messagebox.showerror("目标解析失败", "\n".join(errors))
            return
        intranet = self._mode == "内网"
        if not names and not domains and not ips and not intranet:
            messagebox.showwarning(
                "缺少目标",
                "请输入单位名称 / 域名 / IP / 网段\n"
                "可输入多个，空格或逗号分隔，例如：\n"
                "  example.com 2.2.2.2 1.1.1.1/24 某公司简称")
            return
        mode = MODE_MAP.get(self._mode, "standard")
        targeted = self._mode == "定向"
        intranet = self._mode == "内网"
        phases = self._selected_phases() if self._mode == "自定义" else []
        if self._mode == "自定义" and not phases:
            messagebox.showwarning("自定义模式",
                                   "至少勾选一个功能点（勾=跑，不勾=跳过）。")
            return
        # 自定义勾了主动类能力（端口/复核/轻量探测/敏感路径）→ 同样要授权确认
        custom_active = self._mode == "自定义" and (
            {"active3", "verify", "probe3", "sensitive"} & set(phases))
        if (mode == "active" or custom_active or intranet) and not self.var_auth.get():
            messagebox.showwarning("需要授权确认",
                                   "主动扫描会真实访问并扫描目标，请先勾选书面授权确认。")
            return
        if self.var_fullports.get():
            if not messagebox.askyesno("全端口确认", "全端口 1-65535 非常慢，确定继续？"):
                return
        if self.var_scan_asn.get() and not self.var_auth.get():
            messagebox.showwarning("需要授权", "扫描 ASN 网段属于主动行为，请先勾选书面授权确认。")
            return
        # 筛选器模式：只对提供的资产清单做归属分类，不扫描不触碰目标
        if mode == "scope":
            if not names and not domains and not ips:
                messagebox.showwarning(
                    "缺少判定基准",
                    "筛选器需要判定基准：请先在上方目标框输入单位名称/域名/IP"
                    "（资产清单将逐一与基准比对，判定 属于/相似/无关）。")
                return
            path = self.var_scope_file.get().strip() or self._pick_scope_list()
            if not path:
                return
            self.var_scope_file.set(path)   # 高级参数里同步可见
            self.lbl_scope_file.configure(text=path, text_color=TEXT)
            self._run_scope_check_gui()
            return
        platforms = [n for n, v in self.var_platforms.items() if v.get()]
        packages = [p.strip() for p in re.split(r"[;\n]+", self.var_packages.get())
                    if p.strip()]
        outdir = os.path.abspath(self.var_out.get().strip() or "cybercensus_out")
        args = build_args(
            mode, platforms,
            threads=_to_int(self.cmb_threads.get(), 20),
            provider_pages=_to_int(self.cmb_pages.get(), 1),
            cscan=self.var_cscan.get(),
            top=_to_int(self.cmb_top.get(), 0),
            ports=self.var_ports.get().strip(),
            ports_file=self.var_ports_file.get().strip(),
            full_ports=self.var_fullports.get(),
            out=outdir,
            debug_provider=self.var_debug.get(),
            sensitive=(None if self._mode == "自定义"
                       else self.var_sensitive.get()),
            probe_interval=0.0,
            webhook=self.var_webhook.get().strip(),
            ext=self.var_ext.get(),
            packages=packages,
            intel=self.var_intel.get().strip(),
            fast=self.var_fast.get(),
            paths=self.var_paths.get(),
            provider_keyword=self.var_pkw.get(),
            asn=self.var_asn.get().strip(),
            scan_asn=self.var_scan_asn.get(),
            watch=_to_int(self.var_watch.get(), 0),
            scope_file=self.var_scope_file.get().strip(),
            only_scope=self.var_only_scope.get(),
            keep=_to_int(self.var_keep.get(), 0),
            udp=self.var_udp.get(),
            targeted=targeted,
            phases=phases,
            intranet=intranet,
            intranet_auto=(self.var_intranet_auto.get()
                           if self._mode == "内网" else True),
            intranet_nets=[x.strip() for x in
                           self.var_intranet_nets.get().replace(",", " ").split()
                           if x.strip()] if self._mode == "内网" else None,
            intranet_skip=self.var_intranet_skip.get() if self._mode == "内网" else "",
            intranet_sensitive=self.var_it_sensitive.get(),
            intranet_dirs=self.var_it_dirs.get(),
            intranet_follow=(self.var_it_follow.get()
                             if self._mode == "内网" else False),
        )
        if self._mode == "自定义":
            # 勾选项与底层开关对齐：勾=开，不勾=关（build_args 只认 mode）
            args.verify = "verify" in phases
            args.probe_found = "probe3" in phases
            args.no_probe = False
            args.no_ext = "ext" not in phases
            args.no_hints = "risk_hints" not in phases
            args.no_apps = "apps" not in phases
            args.no_providers = "providers" not in phases
            args.no_discover = "bootstrap" not in phases
        self._last_out_dir = args.out
        self._last_watch = max(0, int(getattr(args, "watch", 0) or 0))
        if getattr(self, "_auto_timer", None):
            try:
                self.after_cancel(self._auto_timer)
            except Exception:
                pass
            self._auto_timer = None

        # 重置界面状态
        self.txt_log.configure(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.tree_apps.delete(*self.tree_apps.get_children())
        self._asset_filter = None
        self._asset_by_iid = {}
        self._checked = set()
        self.var_asset_search.set("")
        self._last_engine = None
        self._apply_card_styles()
        for card in (self.card_confirmed, self.card_suspect, self.card_rejected):
            card.configure(text="…")
        self.btn_report.configure(state="disabled")
        self.btn_open_out.configure(state="disabled")
        self.btn_open_report.configure(state="disabled")
        self.btn_open_html.configure(state="disabled")
        self._last_md_path = None
        self._last_html_path = None
        self.tabview.set(tr("运行日志"))

        self._set_running(True)
        self._stop_flag.clear()
        # 断点续扫：输出目录里有「停止并输出」自动保存的断点时，询问是否继续
        try:
            _cps = [os.path.join(outdir, n)
                    for n in sorted(os.listdir(outdir))
                    if n.startswith("checkpoint_") and n.endswith(".json")]
        except Exception:
            _cps = []
        if _cps and messagebox.askyesno(
                tr("发现未完成任务"),
                tr("上次扫描中途停止，已保存断点。\n\n%s\n\n是否从断点继续？（选「否」则全新扫描）")
                % os.path.basename(_cps[-1])):
            args.resume = _cps[-1]
            self._append_log("从断点继续: %s" % os.path.basename(_cps[-1]), "#")
        if not platforms:
            self._append_log("未选择任何平台（或未配 Key）：只跑本地被动采集。", "!")
        self._append_log("目标已提交，开始测绘…", "#")
        self.bar.set(0)
        self._scan_start = time.time()
        self._eta = None
        self._prog_samples = []
        self._eta_samples = []
        self._last_prog_time = self._scan_start
        self._prog_stage = ""
        self.lbl_progress.configure(text=tr("0% · 估算中…"), text_color=ACCENT)

        cybercensus.LOG_HOOK = lambda msg, level: self._queue.put(("log", msg, level))
        cybercensus.PROGRESS_HOOK = (
            lambda pct, text="": self._queue.put(("progress", pct, text)))
        self._worker = threading.Thread(target=self._run,
                                        args=(args, names, domains, ips),
                                        daemon=True)
        self._worker.start()

    def _run(self, args, names, domains, ips):
        try:
            # 界面模式：只采集+分级，结果先展示在"资产列表"，
            # 报告由用户点"生成报告"时按所选格式再写文件
            eng, _files, _jp, _mp = cybercensus.run_pipeline(
                args, names, domains, ips,
                should_stop=self._stop_flag.is_set, do_output=False,
                resume=getattr(args, "resume", "") or "",
                engine_cb=lambda e: setattr(self, "_live_engine", e))
            self._queue.put(("done", (eng,)))
        except Exception:
            self._queue.put(("error", traceback.format_exc()))

    def _auto_restart(self):
        self._auto_timer = None
        if self._worker and self._worker.is_alive():
            return
        try:
            self._append_log("持续监控：自动开始下一轮扫描…", "#")
            self._on_start()
        except Exception:
            pass

    def _on_stop(self):
        if self._auto_timer:
            try:
                self.after_cancel(self._auto_timer)
            except Exception:
                pass
            self._auto_timer = None
            self.btn_stop.configure(state="disabled", text="⏹ 停止并输出")
            self._append_log("已取消持续监控（本次结果保留）。", "!")
            return
        if not (self._worker and self._worker.is_alive()):
            return
        self._stop_flag.set()
        self.btn_stop.configure(state="disabled")
        self._append_log("已请求停止：当前阶段结束后对已收集数据做分级输出。", "!")

    def _set_running(self, running):
        self.btn_start.configure(state="disabled" if running else "normal")
        self.btn_stop.configure(state="normal" if running else "disabled",
                                text=tr("⏹ 停止并输出"))
        if hasattr(self, "btn_pause"):
            self.btn_pause.configure(state="normal" if running else "disabled")
            if not running:
                self.btn_pause.configure(text=tr("⏸ 暂停"))
        if running:
            self._set_status("● 运行中", ORANGE)
        else:
            self.bar.stop()

    def _on_pause(self):
        """暂停/继续：长循环在闸门处挂起，继续后原地接着跑（不断点重扫）。"""
        eng = getattr(self, "_live_engine", None)
        if not (eng and self._worker and self._worker.is_alive()):
            return
        eng.paused = not getattr(eng, "paused", False)
        if eng.paused:
            self.btn_pause.configure(text=tr("▶ 继续"))
            self._set_status("● 已暂停", ORANGE)
            self._append_log("已暂停：正在运行的请求收尾后挂起，点「继续」原地接着跑。", "!")
        else:
            self.btn_pause.configure(text=tr("⏸ 暂停"))
            self._set_status("● 运行中", ORANGE)
            self._append_log("已继续。", "+")

    # ---- 队列轮询（工作线程 → 界面线程）----
    def _poll(self):
        try:
            while True:
                item = self._queue.get_nowait()
                if item[0] == "log":
                    self._append_log(item[1], item[2])
                elif item[0] == "progress":
                    self._on_progress(item[1], item[2])
                elif item[0] == "done":
                    self._on_done(*item[1])
                elif item[0] == "report_done":
                    self._on_report_done(*item[1])
                elif item[0] == "error":
                    self._on_error(item[1])
                elif item[0] == "scope_check_done":
                    self._on_scope_check_done(item[1])
        except queue.Empty:
            pass
        self.after(100, self._poll)

    @staticmethod
    def _fmt_dur(sec):
        sec = max(0, int(sec))
        if sec < 60:
            return "%d 秒" % sec
        if sec < 3600:
            return "%d 分 %02d 秒" % (sec // 60, sec % 60)
        return "%d 时 %02d 分" % (sec // 3600, (sec % 3600) // 60)

    def _on_progress(self, pct, text=""):
        try:
            pct = max(0, min(100, int(pct)))
        except Exception:
            return
        now = time.time()
        self.bar.set(pct / 100.0)
        elapsed = max(0.1, now - (self._scan_start or now))
        self._last_prog_time = now
        if text:
            self._prog_stage = text
        if pct >= 100:
            self.lbl_progress.configure(
                text=tr("100%% · 用时 %s") % self._fmt_dur(elapsed),
                text_color=GREEN)
            return
        if pct <= 0:
            self.lbl_progress.configure(text=tr("0% · 估算中…"), text_color=ACCENT)
            return

        # 全程总时间估算：按"自扫描开始的整体进度速率"外推剩余时间，
        # 而不是按最近 90 秒的局部速率——后者每进一个快/慢阶段数字就大跳，
        # 用户要的是"这个任务总共还要多久"的稳定预期。
        # 各阶段快慢差异用中位数 + EWMA 双重平滑消化。
        self._prog_samples.append((now, pct))
        raw = None
        if len(self._prog_samples) >= 2 and elapsed >= 8 and pct >= 3:
            t0, p0 = self._prog_samples[0]
            dt = now - t0
            dp = pct - p0
            if dt >= 5 and dp > 0:
                raw = (100 - pct) * dt / dp
        if raw is not None:
            self._eta_samples.append(raw)
            self._eta_samples = self._eta_samples[-11:]
            ordered = sorted(self._eta_samples)
            med = ordered[len(ordered) // 2]
            # 轻平滑：新估算占 40%，避免单次上报让数字大幅跳动
            self._eta = med if self._eta is None else self._eta * 0.6 + med * 0.4
        stage = (self._prog_stage or "")[:44]
        if self._eta is None or elapsed < 8 or pct < 3:
            self.lbl_progress.configure(
                text=tr("%d%% · %s · 估算中…") % (pct, stage or tr("准备")),
                text_color=ACCENT)
        else:
            self.lbl_progress.configure(
                text=tr("%d%% · %s · 约剩 %s")
                     % (pct, stage or tr("扫描"), self._fmt_dur(self._eta)),
                text_color=ACCENT)

    def _tick_eta(self):
        """进度行心跳：让用户随时知道"还活着、日志多久没更新"。

        每 2 秒在进度文案后追加「已运行 X 分 · 日志 N 秒前更新」；
        长时间（40 秒）没有进度上报时整行变橙色提示"当前阶段较慢"。
        """
        try:
            running = self._worker and self._worker.is_alive()
            if running and self.lbl_progress is not None:
                base = self.lbl_progress.cget("text")
                # 剥离上一轮追加的心跳/提示后缀，避免重复拼接
                for sep in (" · 已运行 ", " · 当前阶段较慢…", " · 估算中…"):
                    base = base.split(sep)[0]
                base = base.split(" · 约剩")[0]
                elapsed_txt = ""
                if self._scan_start:
                    elapsed_txt = self._fmt_dur(max(0, time.time() - self._scan_start))
                last = getattr(self, "_last_log_time", 0)
                gap = (tr("%d 秒前更新") % int(time.time() - last)) if last \
                    else "—"
                if (self._last_prog_time
                        and time.time() - self._last_prog_time > 40):
                    self.lbl_progress.configure(
                        text=tr("%s · 当前阶段较慢…") % base, text_color=ORANGE)
                else:
                    self.lbl_progress.configure(
                        text="%s · %s · %s" % (base, elapsed_txt, gap)
                        if elapsed_txt else base,
                        text_color=ACCENT)
            self.after(2000, self._tick_eta)
        except Exception:
            pass

    def _on_done(self, eng):
        self._set_running(False)
        self.bar.set(1)
        if self._scan_start:
            self.lbl_progress.configure(
                text=tr("100%% · 用时 %s") % self._fmt_dur(time.time() - self._scan_start),
                text_color=GREEN)
        self._last_engine = eng
        # 内网模式：结果进"内网资产"专属视图（不进外网资产列表/筛选）
        if getattr(self, "_mode", "") == "内网":
            try:
                self.tabview.set(tr("内网资产"))
                tree = self.tree_intranet
                for iid in tree.get_children():
                    tree.delete("")
                rows = []
                for a in sorted(eng.assets.values(),
                                key=lambda x: (x.host, str(x.port or ""))):
                    ports = ""
                    svc = ""
                    hostname = ""
                    note = ""
                    if a.scheme == "host" or not a.port:
                        evs = "; ".join(a.evidence or [])
                        m = re.search(r"开放端口 ([\d,]+)", evs)
                        ports = m.group(1) if m else ""
                        nb = [e.split(":", 1)[1] for e in (a.evidence or [])
                              if e.startswith("B|NetBIOS名:")]
                        ptr = [e.split(":", 1)[1] for e in (a.evidence or [])
                               if e.startswith("B|PTR反查:")]
                        hostname = nb[0] if nb else (ptr[0] if ptr else "")
                        if any(e.startswith("W|疑似域控") for e in (a.evidence or [])):
                            note = "疑似域控/AD"
                    else:
                        ports = str(a.port)
                        svc = (a.tech or "").split(" ")[0] or a.scheme
                        hostname = a.host if a.scheme and a.host and not re.match(
                            r"^\d+\.\d+\.\d+\.\d+$", a.host) else ""
                        note = a.title or ""
                    rows.append((a.host, ports, svc, hostname, note))
                for r in rows:
                    tree.insert("", "end", values=r)
                self.lbl_intranet.configure(
                    text=tr("// INTRANET  ·  内网资产 %d 条（发现即登记，不参与外网证据分级）")
                    % len(rows))
            except Exception:
                pass
        counts = {"确认": 0, "疑似": 0, "存疑": 0}
        for a in eng.assets.values():
            counts[a.confidence] = counts.get(a.confidence, 0) + 1
        self.card_confirmed.configure(text=str(counts["确认"]))
        self.card_suspect.configure(text=str(counts["疑似"]))
        self.card_rejected.configure(text=str(counts["存疑"]))
        self._populate_table(eng)
        self._populate_apps(eng)
        self._populate_breakdown(eng)
        self._append_log("=" * 60, "#")
        self._append_log("完成：确认 %d | 疑似 %d | 剔除 %d | 合计 %d"
                         % (counts["确认"], counts["疑似"], counts["存疑"], len(eng.assets)), "#")
        if (self._last_watch and not self._stop_flag.is_set()
                and self.winfo_exists()):
            ms = self._last_watch * 60 * 1000
            self._auto_timer = self.after(ms, self._auto_restart)
            self.btn_stop.configure(state="normal", text=tr("⏹ 停止监控"))
            self._append_log("持续监控：%d 分钟后自动进行下一轮（点「停止监控」或关闭窗口可停止）"
                             % self._last_watch, "#")
        extra = []
        if getattr(eng, "apps", None):
            extra.append("APP %d 个" % len(eng.apps))
        if getattr(eng, "packages", None):
            extra.append("APP/小程序包 %d 个" % len(eng.packages))
        if getattr(eng, "js_secrets", None):
            extra.append("JS 密钥线索 %d 处" % len(eng.js_secrets))
        if getattr(eng, "ext_hits", None):
            extra.append("外部工具命中 %d 条" % len(eng.ext_hits))
        if extra:
            self._append_log("其他发现：" + " / ".join(extra) + "（报告中有单独章节）", "+")
        # 即使资产为 0，只要 APP / 包 / 密钥等有结果，也允许生成报告
        has_results = bool(eng.assets or extra)
        if has_results:
            self.btn_report.configure(state="normal")   # 结果就绪，可按需生成报告
            if eng.assets:
                self.tabview.set(tr("资产列表"))
            elif getattr(eng, "apps", None):
                self.tabview.set(tr("APP 应用"))
            self._set_status("● 扫描完成", GREEN)
        else:
            self._append_log("未发现任何资产或线索，无需生成报告。", "!")
            self._set_status("● 未发现资产", ORANGE)

    def _on_error(self, tb_text):
        self._set_running(False)
        self.bar.set(0)
        self.lbl_progress.configure(text=tr("0% · 出错"), text_color=RED)
        self._set_status("● 出错", RED)
        for card in (self.card_confirmed, self.card_suspect, self.card_rejected):
            card.configure(text="0")
        if getattr(self, "_last_engine", None) is not None:
            self.btn_report.configure(state="normal")
        self._append_log("运行出错：", "!")
        for line in tb_text.strip().splitlines()[-8:]:
            self._append_log("  " + line, "!")

    # ---- 生成报告（按需导出，用户选格式）----
    def _open_report_dialog(self):
        eng = getattr(self, "_last_engine", None)
        if eng is None:
            return
        win = ctk.CTkToplevel(self)
        win.title("生成报告")
        win.geometry("600x590")
        win.resizable(False, False)
        win.after(300, lambda: win.grab_set())

        ctk.CTkLabel(win, text=tr("选择要导出的报告格式"),
                     font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w",
                                                                    padx=18, pady=(14, 2))
        ctk.CTkLabel(win, text=tr("可多选；每个格式的用途见括号说明"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).pack(anchor="w", padx=20, pady=(0, 6))

        var_html = ctk.BooleanVar(value=True)
        var_pdf = ctk.BooleanVar(value=False)
        var_docx = ctk.BooleanVar(value=False)
        var_txt = ctk.BooleanVar(value=False)
        var_md = ctk.BooleanVar(value=True)
        var_csv = ctk.BooleanVar(value=True)
        var_json = ctk.BooleanVar(value=False)

        opts = [
            (var_html, tr("网页报告（HTML）—— 带资产关系图，适合交付、浏览器直接查看/打印")),
            (var_pdf, tr("PDF 报告 —— 由 HTML 无头打印生成，适合邮件、存档、打印（需 Edge/Chrome）")),
            (var_docx, tr("Word 报告（DOCX）—— 可编辑，适合二次编写、加公司抬头")),
            (var_txt, tr("纯文本报告（TXT）—— 适合贴聊天工具、工单系统、邮件正文")),
            (var_md, tr("Markdown 报告（MD）—— 纯文本带排版标记，适合 Git/文档系统")),
            (var_csv, tr("资产台账（CSV）—— 适合 Excel 管理、筛选、交付客户")),
            (var_json, tr("原始数据（JSON）—— 完整结构化数据，适合程序二次处理")),
        ]
        for var, label in opts:
            ctk.CTkSwitch(win, text=label, variable=var,
                          font=ctk.CTkFont(size=12)
                          ).pack(anchor="w", padx=22, pady=4)

        ctk.CTkLabel(win, text=tr("提示：PDF 依赖本机 Edge/Chrome；没有浏览器时请选 HTML。"),
                     font=self.f_mono_sm, text_color=GRAY
                     ).pack(anchor="w", padx=22, pady=(4, 0))

        frm_dir = ctk.CTkFrame(win, fg_color="transparent")
        frm_dir.pack(fill="x", padx=18, pady=(10, 4))
        ctk.CTkLabel(frm_dir, text=tr("保存到")).pack(side="left", padx=(0, 6))
        var_out = ctk.StringVar(value=self.var_out.get().strip() or "cybercensus_out")
        ctk.CTkEntry(frm_dir, textvariable=var_out).pack(side="left", fill="x",
                                                         expand=True, padx=(0, 6))
        ctk.CTkButton(frm_dir, text=tr("浏览…"), width=70,
                      command=lambda: var_out.set(
                          filedialog.askdirectory(initialdir=BASE_DIR) or var_out.get())
                      ).pack(side="left")

        def _generate():
            fmts = [k for k, v in (
                ("html", var_html.get()), ("pdf", var_pdf.get()),
                ("docx", var_docx.get()), ("txt", var_txt.get()),
                ("md", var_md.get()), ("csv", var_csv.get()),
                ("json", var_json.get())) if v]
            if not fmts:
                messagebox.showwarning("未选择格式", "请至少选择一种报告格式。", parent=win)
                return
            win.destroy()
            self._generate_report(eng, fmts, var_out.get().strip() or "cybercensus_out")

        ctk.CTkButton(win, text=tr("生成"), width=110, command=_generate
                      ).pack(pady=(12, 16))

    def _generate_report(self, eng, fmts, outdir):
        outdir = os.path.abspath(outdir)
        eng.args.output_formats = ",".join(fmts)
        eng.args.out = outdir
        self._last_out_dir = outdir

        def _job():
            try:
                cybercensus.LOG_HOOK = lambda msg, level: self._queue.put(("log", msg, level))
                files, json_path, md_path = eng.output()
                self._queue.put(("report_done", (files, json_path, md_path)))
            except Exception:
                self._queue.put(("error", traceback.format_exc()))

        self.btn_report.configure(state="disabled")
        self._append_log("== 生成报告（%s）==" % "+".join(fmts), "#")
        threading.Thread(target=_job, daemon=True).start()

    def _on_report_done(self, files, json_path, md_path):
        n = len(files) + (1 if json_path else 0) + (1 if md_path else 0)
        if n == 0:
            self._append_log("报告生成失败：没有产生任何文件（PDF 需要本机 Edge/Chrome）", "!")
            self.btn_report.configure(state="normal")
            self._set_status("● 报告生成失败", RED)
            messagebox.showwarning("生成失败",
                                   "没有生成任何文件，请查看运行日志；"
                                   "PDF 需要本机安装 Edge 或 Chrome。")
            return
        self._append_log("报告已生成：%d 个文件" % n, "+")
        if files.get("confirmed"):
            self._append_log("确认台账：%s" % files["confirmed"], "+")
        if md_path:
            self._last_md_path = md_path
            self._append_log("可读报告：%s" % md_path, "+")
        self.btn_report.configure(state="normal")
        if files or json_path or md_path:
            self.btn_open_out.configure(state="normal")
        if md_path:
            self.btn_open_report.configure(state="normal")
        if files.get("html"):
            self._last_html_path = files["html"]
            self.btn_open_html.configure(state="normal")
            self._append_log("网页报告：%s" % files["html"], "+")
        for key, label in (("docx", "Word 报告"), ("pdf", "PDF 报告"),
                           ("txt", "纯文本报告")):
            if files.get(key):
                self._append_log("%s：%s" % (label, files[key]), "+")
        self._set_status("● 报告已生成", GREEN)
        messagebox.showinfo("完成", "报告已生成（%d 个文件），见「打开输出文件夹」。" % n)

    # ---- 打开产物 ----
    def _open_out(self):
        if self._last_out_dir and os.path.isdir(self._last_out_dir):
            os.startfile(self._last_out_dir)   # noqa: S606 (Windows only)

    def _open_report(self):
        if self._last_md_path and os.path.isfile(self._last_md_path):
            os.startfile(self._last_md_path)   # noqa: S606

    def _open_html(self):
        if self._last_html_path and os.path.isfile(self._last_html_path):
            os.startfile(self._last_html_path)   # noqa: S606

    # ---- 日志输出 ----
    def _append_log(self, msg, level="*"):
        # 缓冲（主题/语言重建 UI 后重放）；超长截断防内存增长
        self._log_lines.append((msg, level))
        self._last_log_time = time.time()   # 心跳：进度行显示"日志 N 秒前更新"
        if len(self._log_lines) > 2000:
            self._log_lines = self._log_lines[-1500:]
        tag = {"#": "hdr", "+": "good", "!": "warn"}.get(level, "norm")
        self.txt_log.configure(state="normal")
        try:
            self.txt_log.insert("end", "[%s] %s\n" % (level, msg), tag)
        except Exception:
            self.txt_log.insert("end", "[%s] %s\n" % (level, msg))
        self.txt_log.see("end")
        self.txt_log.configure(state="disabled")

    # ---- 关闭 ----
    def _on_close(self):
        """点 X 退出：扫描/巡航进行中时三选——后台运行 / 直接退出 / 取消。

        后台运行 = 隐藏窗口，扫描线程/巡航子进程继续跑，任务栏托盘无图标
        但进程保留；重新打开 exe 会是全新实例（旧实例跑完即退出）。
        """
        scanning = bool(self._worker and self._worker.is_alive())
        cruising = bool(getattr(self, "_cruise_proc", None)
                        and self._cruise_proc.poll() is None)
        if scanning or cruising:
            what = tr("扫描") if scanning else tr("后台巡航")
            if cruising and scanning:
                what = tr("扫描与后台巡航")
            ans = messagebox.askyesnocancel(
                APP_TITLE,
                tr("%s仍在运行。\n\n"
                   "是 = 最小化到后台继续运行（窗口隐藏，任务完成后进程自动退出）\n"
                   "否 = 终止 %s 并退出程序\n"
                   "取消 = 返回窗口") % (what, what))
            if ans is None:
                return
            if ans:                       # 后台运行：隐藏窗口，不终止进程
                try:
                    self.withdraw()
                    return
                except Exception:
                    pass
        cybercensus.LOG_HOOK = None
        if getattr(self, "_cruise_proc", None):
            try:
                if self._cruise_proc.poll() is None:
                    self._cruise_proc.terminate()
            except Exception:
                pass
        self._stop_flag.set()
        if self._auto_timer:
            try:
                self.after_cancel(self._auto_timer)
            except Exception:
                pass
        self.destroy()


def _run_cli_tasks(argv):
    """exe / pyw 的 CLI 模式：后台定时巡航（无窗口，输出写日志）。"""
    log_path = os.path.join(BASE_DIR, "cybercensus_cruise.log")
    log = open(log_path, "a", encoding="utf-8", buffering=1)
    sys.stdout = log
    sys.stderr = log
    sys.argv = ["cybercensus.py"] + list(argv)
    try:
        return cybercensus.main()
    finally:
        try:
            log.flush()
        except Exception:
            pass


def _enable_dpi_awareness():
    """Windows 高 DPI 感知：不声明时系统按 96DPI 位图拉伸——
    125%/150% 缩放的机器上界面模糊且控件比例失真（用户反馈的
    "别人电脑上比例很难操作"）。PerMonitorV2 让 CTk 拿到真实 DPI。"""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PerMonitorV2
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()    # 旧系统兜底
            except Exception:
                pass
    except Exception:
        pass


def main(argv=None):
    _enable_dpi_awareness()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--tasks", "--tasks-once", "--tasks-status"):
        return _run_cli_tasks(argv)
    if "--smoke" in argv:
        # 自检：构建界面后立即销毁（验证控件/布局无异常）
        app = App()
        app.update_idletasks()
        app.update()
        app.destroy()
        print("GUI smoke OK")
        return 0
    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
