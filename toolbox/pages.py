"""
toolbox/pages.py
各个功能页面。每个页面是一个 ttk.Frame，被主窗口装载到右侧内容区。
新增功能 = 在这里加一个 Page 类，再到 main.py 的 IMPLEMENTED 里注册。
"""
import base64
import os
import queue
import re
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime
from tkinter import ttk, messagebox, filedialog

from .core_password import generate_password, check_strength
from .core_scan import (scan_range, service_name, parse_target, scan_hosts,
                        guess_local_network)
from .core_ip import (query_ip, query_self, query_many, split_ips,
                      classify_ip, GEO_FIELDS, NET_FIELDS)
from .core_whois import (query_whois_many, normalize_domain,
                         DETAIL_FIELDS as WHOIS_FIELDS)
from .core_subdomain import (brute, status_of, load_wordlist,
                             DEFAULT_WORDS,
                             normalize_domain as normalize_sub)
from .core_crawler import crawl, save_csv, TOTAL_PAGES
from .core_blindsqli import (blind_query, build_payload, PRESET_TARGETS,
                             brute_cost)
from .target_sqli import start_server, DEFAULT_PORT
# core_dump 也有 save_csv（导出表数据），与爬虫那个重名，起别名区分
from .core_dump import (dump_table, estimate_cost,
                        save_csv as save_dump_csv)
# core_backdoor 的 DEFAULT_PORT 与靶场(8899)重名，起别名区分
from .core_backdoor import (BackdoorServer, BackdoorClient, default_root,
                            preset_commands,
                            DEFAULT_HOST as BACKDOOR_HOST,
                            DEFAULT_PORT as BACKDOOR_PORT)
# core_ssh 的 brute / load_wordlist 与 core_subdomain 重名，统一加 ssh_ 前缀
from .core_ssh import (brute as ssh_brute, probe, try_login,
                       load_wordlist as load_ssh_wordlist,
                       expand_with_suffixes, estimate as ssh_estimate,
                       BUILTIN_PASSWORDS, BUILTIN_USERS,
                       ST_SUCCESS, ST_FAILED, ST_BLOCKED, ST_ERROR)
from .target_ssh import (SshTarget, DEFAULT_ACCOUNTS,
                         DEFAULT_PORT as SSH_TARGET_PORT)
# core_dirscan 的 scan / load_wordlist / save_csv 与前面几个重名，统一加前缀
from .core_dirscan import (scan as dir_scan, probe_baseline,
                           normalize_base as dir_normalize_base,
                           load_wordlist as load_dir_wordlist,
                           save_csv as save_dir_csv, DEFAULT_PATHS)
# target_web 的 start_server / DEFAULT_PORT 也和注入靶场重名，加前缀区分
from .target_web import (start_server as start_web_target, set_soft404,
                         DEFAULT_PORT as WEB_TARGET_PORT)
from .core_report import (collect, render_html, save_html,
                          PORT_RISK, ADMIN_PORTS, LEVEL_ORDER)


# ============================================================
# 通用小工具：Treeview 鼠标悬停提示
# ============================================================
class _Tooltip:
    """给 tkinter 控件用的轻量提示框（跟随鼠标）。"""

    def __init__(self, parent):
        self.parent = parent
        self._tip = None
        self._text = ""

    def show(self, x, y, text):
        if self._tip is not None:
            self.hide()
        text = str(text).strip()
        if not text or text == "—":
            return
        self._text = text
        self._tip = tk.Toplevel(self.parent)
        self._tip.wm_overrideredirect(True)
        self._tip.wm_geometry(f"+{x}+{y}")
        self._tip.attributes("-topmost", True)
        lbl = tk.Label(self._tip, text=text, justify="left",
                       background="#ffffe0", foreground="#1a1a1a",
                       relief="solid", borderwidth=1,
                       font=("Microsoft YaHei", 10),
                       padx=6, pady=3)
        lbl.pack()

    def hide(self):
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None


class _TreeTooltipMixin:
    """给任意 Treeview 表格加「鼠标悬停显示完整内容」的能力。

    用法：在 _build() 里调用  self._attach_tooltip(tree, columns)
    columns 形如 [("port", "端口", 90), ("service", "常见服务", 420), ...]，
    取每项的第 0 个元素作为取值用的列名。
    """

    def _attach_tooltip(self, tree, columns):
        self._tooltip = _Tooltip(self)
        self._tt_tree = tree
        self._tt_cols = [c[0] for c in columns]
        tree.bind("<Motion>", self._on_tree_motion)
        tree.bind("<Leave>", lambda e: self._tooltip.hide())

    def _on_tree_motion(self, event):
        tree = self._tt_tree
        if tree.identify("region", event.x, event.y) != "cell":
            self._tooltip.hide()
            return
        col = tree.identify_column(event.x)
        row = tree.identify_row(event.y)
        if not col or not row or col == "#0":
            self._tooltip.hide()
            return
        try:
            key = self._tt_cols[int(col[1:]) - 1]
        except (ValueError, IndexError):
            self._tooltip.hide()
            return
        self._tooltip.show(event.x_root + 14, event.y_root + 10,
                           tree.set(row, key))


# ============================================================
# 通用小工具：表格选中哪行，详情区就显示哪行
# ============================================================
class _DetailSelectMixin:
    """把「详情区跟随选中行」的逻辑抽出来复用（功能 3/4/5/6/7 都用同一套）。

    用法（三步）：
      1. 页面类继承本 mixin
      2. _build() 里建好表格后调用  self._attach_detail(tree)
      3. 实现 _render_detail(data)，把该行的完整数据渲染进详情区

    入库时用 self._put_row(rows, key, values, data) 代替手写 insert/item，
    删行时用 self._drop_row(rows, key) 代替 tree.delete —— 否则 row_data 会残留脏数据。

    内部维护 self.row_data：行 id -> 该行的完整数据（dict 或任意对象）。
    新增/刷新结果时**不会**自动切详情区，只有用户点选才切（避免"被最近一条刷掉"）。
    """

    def _attach_detail(self, tree):
        self._dt_tree = tree
        self.row_data = {}
        tree.bind("<<TreeviewSelect>>", self._on_select)

    def _put_row(self, rows, key, values, data):
        """插入或覆盖刷新一行，同时缓存完整数据。返回 (iid, is_new)"""
        if key in rows:
            iid = rows[key]
            self._dt_tree.item(iid, values=values)
            is_new = False
        else:
            iid = self._dt_tree.insert("", "end", values=values)
            rows[key] = iid
            is_new = True
        self.row_data[iid] = data
        return iid, is_new

    def _drop_row(self, rows, key):
        """删掉一行（如端口这次扫出来是关的），缓存一起清"""
        iid = rows.pop(key, None)
        if iid is None:
            return
        self.row_data.pop(iid, None)
        self._dt_tree.delete(iid)

    def _on_select(self, event=None):
        sel = self._dt_tree.selection()
        if not sel:
            return
        data = self.row_data.get(sel[0])
        if data is not None:
            self._render_detail(data)

    def _clear_row_data(self):
        self.row_data.clear()


# ============================================================
# 功能 1：随机密码生成 + 强度检测
# ============================================================
class PasswordPage(ttk.Frame):
    def __init__(self, master):
        super().__init__(master)
        self._build()

    def _build(self):
        pad = {"padx": 12, "pady": 6}

        # 标题
        ttk.Label(self, text="随机密码生成 + 强度检测",
                  font=("Microsoft YaHei", 14, "bold")).grid(row=0, column=0, columnspan=4, sticky="w", **pad)

        # 长度
        ttk.Label(self, text="密码长度:").grid(row=1, column=0, sticky="w", **pad)
        self.length_var = tk.IntVar(value=16)
        ttk.Spinbox(self, from_=4, to=64, textvariable=self.length_var, width=8)\
            .grid(row=1, column=1, sticky="w")

        # 字符集
        ttk.Label(self, text="字符集:").grid(row=2, column=0, sticky="w", **pad)
        self.charset_var = tk.StringVar(value="all")
        cf = ttk.Frame(self)
        cf.grid(row=2, column=1, columnspan=3, sticky="w")
        for i, (key, label) in enumerate([
            ("digits", "纯数字"), ("letters", "纯字母"),
            ("alphanumeric", "数字+字母"), ("all", "数字+字母+符号"),
        ]):
            ttk.Radiobutton(cf, text=label, value=key, variable=self.charset_var)\
                .grid(row=0, column=i, padx=6)

        # 选项
        self.exclude_var = tk.BooleanVar()
        ttk.Checkbutton(self, text="排除易混淆字符 (0 / O / 1 / l / I)",
                        variable=self.exclude_var).grid(row=3, column=1, columnspan=3, sticky="w")

        # 按钮
        bf = ttk.Frame(self)
        bf.grid(row=4, column=0, columnspan=4, pady=10)
        ttk.Button(bf, text="生成密码",     command=self._on_generate, width=14).grid(row=0, column=0, padx=4)
        ttk.Button(bf, text="复制到剪贴板", command=self._on_copy,     width=14).grid(row=0, column=1, padx=4)

        # 结果
        self.result_var = tk.StringVar()
        ttk.Entry(self, textvariable=self.result_var, font=("Consolas", 14), width=46)\
            .grid(row=5, column=0, columnspan=4, padx=12, pady=8, sticky="w")

        # 强度等级
        self.strength_var = tk.StringVar(value="点击「生成密码」开始")
        self.strength_label = ttk.Label(self, textvariable=self.strength_var,
                                         font=("Microsoft YaHei", 13, "bold"))
        self.strength_label.grid(row=6, column=0, columnspan=4, sticky="w", padx=12)

        # 详细评估
        self.details = tk.Text(self, height=8, width=68, state="disabled", font=("Consolas", 10))
        self.details.grid(row=7, column=0, columnspan=4, padx=12, pady=8, sticky="w")

    def _on_generate(self):
        try:
            pwd = generate_password(self.length_var.get(), self.charset_var.get(), self.exclude_var.get())
        except Exception as e:
            self._err(str(e)); return
        self.result_var.set(pwd)
        self._show(pwd)

    def _on_copy(self):
        pwd = self.result_var.get()
        if not pwd:
            self._err("请先生成一个密码"); return
        self.clipboard_clear()
        self.clipboard_append(pwd)
        self.strength_var.set(f"已复制到剪贴板 · {len(pwd)} 位")

    def _show(self, pwd):
        score, level, color, details = check_strength(pwd)
        self.strength_var.set(f"强度: {level}  ·  评分 {score} / 5")
        self.strength_label.configure(foreground=color)
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        for line in details:
            self.details.insert("end", line + "\n")
        self.details.configure(state="disabled")

    def _err(self, msg):
        self.strength_var.set("⚠ " + msg)
        self.strength_label.configure(foreground="#A32D2D")


# ============================================================
# 功能 4：端口扫描（多线程）
#
# 关键：tkinter 是单线程的，直接在主线程扫端口会让界面卡死。
# 做法：后台线程跑扫描 -> 结果塞进 queue -> 主线程用 after() 轮询取出来更新 UI。
# 铁律：后台线程绝对不能直接操作 tkinter 控件。
# ============================================================
class PortScanPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    REPORT_SECTION = "端口扫描"

    def report_rows(self):
        """把结果转成报告用的统一结构（主窗口会在创建页面时自动登记）。"""
        rows = []
        for d in self.row_data.values():
            port = d.get("port")
            svc = (d.get("service") or "").split()[0]
            lv, why = "低危", f"端口 {port} 开放"
            if port in PORT_RISK:
                lv, why = PORT_RISK[port]
            elif port in ADMIN_PORTS:
                lv, why = "中危", "常见管理 / 代理端口，建议确认是否需要对外"
            rows.append({"目标": d.get("host", "—"),
                         "发现": f"{port} / {svc}", "等级": lv, "说明": why})
        return rows

    def __init__(self, master):
        super().__init__(master)
        self.stop_event = threading.Event()
        self.q = queue.Queue()
        self.scanning = False
        self.found = 0
        self.rows = {}          # 端口 -> 表格行 id，用于"覆盖刷新"而不是重复插入
        self.last_host = None   # 上一次扫的目标，换目标才清空
        self._build()

    def _build(self):
        P = {"padx": 12, "pady": 4}

        ttk.Label(self, text="端口扫描（多线程 TCP）",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=8, sticky="w", padx=12, pady=(12, 10))

        # 第 1 行：目标 + 端口范围
        ttk.Label(self, text="目标主机:").grid(row=1, column=0, sticky="w", **P)
        self.host_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(self, textvariable=self.host_var, width=18)\
            .grid(row=1, column=1, columnspan=2, sticky="w")

        ttk.Label(self, text="端口范围:").grid(row=1, column=3, sticky="w", padx=(18, 0))
        self.start_var = tk.IntVar(value=1)
        self.end_var = tk.IntVar(value=1024)
        ttk.Spinbox(self, from_=1, to=65535, textvariable=self.start_var, width=8)\
            .grid(row=1, column=4, sticky="w")
        ttk.Label(self, text="~").grid(row=1, column=5)
        ttk.Spinbox(self, from_=1, to=65535, textvariable=self.end_var, width=8)\
            .grid(row=1, column=6, sticky="w")

        # 第 2 行：线程数 + 超时
        ttk.Label(self, text="线程数:").grid(row=2, column=0, sticky="w", **P)
        self.threads_var = tk.IntVar(value=150)
        ttk.Spinbox(self, from_=1, to=500, textvariable=self.threads_var, width=8)\
            .grid(row=2, column=1, sticky="w")
        ttk.Label(self, text="超时(秒):").grid(row=2, column=3, sticky="w", padx=(18, 0))
        self.timeout_var = tk.DoubleVar(value=0.4)
        ttk.Spinbox(self, from_=0.1, to=5.0, increment=0.1,
                    textvariable=self.timeout_var, width=8).grid(row=2, column=4, sticky="w")

        # 第 3 行：预设 + 按钮
        bf = ttk.Frame(self)
        bf.grid(row=3, column=0, columnspan=8, sticky="w", padx=12, pady=10)
        ttk.Button(bf, text="常用 1-1024",     width=13, command=lambda: self._preset(1, 1024))\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="含数据库 1-5000", width=15, command=lambda: self._preset(1, 5000))\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="全端口 1-65535",  width=15, command=lambda: self._preset(1, 65535))\
            .grid(row=0, column=2, padx=3)
        ttk.Button(bf, text="开始扫描", width=12, command=self._on_start)\
            .grid(row=0, column=3, padx=(16, 3))
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=4, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=5, padx=(16, 3))

        # 第 4-5 行：进度条 + 状态
        self.progress = ttk.Progressbar(self, mode="determinate", length=620)
        self.progress.grid(row=4, column=0, columnspan=8, sticky="w", padx=12, pady=(2, 0))
        self.status_var = tk.StringVar(value="就绪 · 建议先扫 127.0.0.1（你自己这台机器）")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").grid(row=5, column=0, columnspan=8,
                                             sticky="w", padx=12, pady=(2, 6))

        # 第 6 行：结果表格
        self.grid_rowconfigure(6, weight=1)
        self.grid_columnconfigure(6, weight=1)

        self.tree = ttk.Treeview(self, columns=("port", "state", "service"),
                                 show="headings", height=10)
        self.tree.heading("port",    text="端口")
        self.tree.heading("state",   text="状态")
        self.tree.heading("service", text="常见服务")
        # 端口/状态是固定短内容，不拉伸；服务名长，随窗口自动变宽
        self.tree.column("port",    width=90,  anchor="center", stretch=False)
        self.tree.column("state",   width=90,  anchor="center", stretch=False)
        self.tree.column("service", width=420, minwidth=220)
        self.tree.grid(row=6, column=0, columnspan=7, sticky="nsew", padx=12, pady=4)

        # 垂直滚动条
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        sb.grid(row=6, column=7, sticky="ns", pady=4)
        self.tree.configure(yscrollcommand=sb.set)

        # 水平滚动条（列宽不够时把内容拖出来看）
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=7, column=0, columnspan=7, sticky="ew", padx=12)
        self.tree.configure(xscrollcommand=hsb.set)

        # 鼠标悬停显示完整内容
        self._attach_tooltip(self.tree, [("port",), ("state",), ("service",)])
        # 选中哪行，下方详情区就显示哪行（不会自动跳到最近一条）
        self._attach_detail(self.tree)

        # 详情区
        ttk.Label(self, text="端口详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .grid(row=8, column=0, columnspan=8, sticky="w", padx=12, pady=(8, 2))
        self.detail = tk.Text(self, height=6, width=82, state="disabled",
                              font=("Consolas", 10))
        self.detail.grid(row=9, column=0, columnspan=7, sticky="w", padx=12, pady=2)
        self._render_detail(None)

        # 合规提示
        ttk.Label(self, text="⚠ 只扫描你自己的机器或已明确授权的目标，未经授权扫描他人主机违法。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=10, column=0, columnspan=8, sticky="w", padx=12, pady=(4, 0))

    # ---- 事件（主线程）----
    def _preset(self, s, e):
        self.start_var.set(s); self.end_var.set(e)

    def _clear_results(self):
        """手动清空——什么时候清由你决定，程序不会自作主张"""
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.found = 0
        self.last_host = None
        self.progress["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _render_detail(self, d):
        """mixin 回调：data 是 {"port": int, "service": str}，None 表示空"""
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if d is None:
            self.detail.insert("end", "请在上方表格中选择一个端口查看详情。")
        else:
            for label, val in [("端口", d["port"]), ("状态", "开放"),
                               ("常见服务", d["service"]),
                               ("目标主机", d["host"])]:
                self.detail.insert("end", f"{label:<10}: {val}\n")
        self.detail.configure(state="disabled")

    def _on_start(self):
        if self.scanning:
            return
        host = self.host_var.get().strip()
        if not host:
            messagebox.showwarning("输入有误", "请填写目标主机（如 127.0.0.1）")
            return
        s, e = self.start_var.get(), self.end_var.get()
        if s > e:
            messagebox.showwarning("输入有误", "起始端口不能大于结束端口")
            return

        # 换了个目标才清空；同一个目标再点"开始扫描"= 重新扫一遍并覆盖旧结果，
        # 这样连续扫 1-1024、再扫 1025-5000，结果能累加在一张表里。
        if self.last_host != host:
            self._clear_results()
            self.last_host = host

        self.scanning = True
        self.stop_event.clear()
        self.progress["value"] = 0
        self.status_var.set(f"正在扫描 {host} ...")

        threading.Thread(target=self._worker, args=(host, s, e), daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.scanning:
            self.stop_event.set()
            self.status_var.set("正在停止，请稍候 ...")

    # ---- 后台线程：只算，不碰 UI ----
    def _worker(self, host, s, e):
        try:
            scan_range(host=host, start=s, end=e,
                       max_workers=self.threads_var.get(),
                       timeout=self.timeout_var.get(),
                       stop_event=self.stop_event,
                       progress_cb=lambda d, t: self.q.put(("progress", d, t)),
                       result_cb=lambda p, st: self.q.put(("result", p, st)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询队列后更新 UI ----
    def _poll(self):
        try:
            while True:
                kind, x, y = self.q.get_nowait()
                if kind == "progress":
                    self.progress["value"] = (x / y * 100) if y else 0
                    self.status_var.set(f"扫描中 ... 已测 {x}/{y} 个端口")
                elif kind == "result":
                    # 覆盖刷新：已存在的端口更新，新端口才插入；
                    # 上次开着这次关了的，从表里删掉（所以"再扫一次"就是真刷新）
                    if y == "open":
                        svc = service_name(x)
                        self._put_row(self.rows, x, (x, "开放", svc),
                                      {"port": x, "service": svc,
                                       "host": self.host_var.get().strip()})
                    elif x in self.rows:
                        self._drop_row(self.rows, x)
                    self.found = len(self.rows)
                elif kind == "done":
                    self.scanning = False
                    self.progress["value"] = 100
                    self.status_var.set(
                        f"完成 · 表中共 {self.found} 个开放端口"
                        f"（本次 {self.start_var.get()}-{self.end_var.get()}）"
                        f" · {datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.scanning = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.scanning:
            self.after(60, self._poll)


# ============================================================
# 功能 3：主机扫描（多线程探活）
#
# 线程模型与功能 4 完全一样：后台线程扫 -> 结果塞 queue -> 主线程 after() 取。
# 区别只在"探测动作"：功能 4 敲端口，功能 3 问"这台机器在不在"。
# ============================================================
class HostScanPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    REPORT_SECTION = "主机扫描"

    def report_rows(self):
        """存活主机进报告；开放了高危端口的提到高危。"""
        rows = []
        for d in self.row_data.values():
            if not d.get("alive"):
                continue
            ports = d.get("open_ports") or []
            bad = [p for p in ports if p in PORT_RISK]
            if bad:
                # 按这些端口里**最严重**的那个定级，不能一律算高危：
                # 比如 SSH(22) 在 PORT_RISK 里是中危，
                # 只开着 22 的主机不该被整台升成高危。
                lv = min((PORT_RISK[p][0] for p in bad),
                         key=lambda x: LEVEL_ORDER.get(x, 99))
                names = ", ".join(f"{p}（{PORT_RISK[p][1].split('：')[0]}）"
                                  for p in bad)
                why = f"存活主机，且开放{lv}端口 {names}"
            else:
                lv = "信息"
                why = (f"存活主机（{d.get('os') or '系统未知'}），开放端口 "
                       f"{', '.join(map(str, ports)) or '无常见端口'}")
            rows.append({"目标": d.get("ip"),
                         "发现": f"存活主机 {d.get('name') or '—'}",
                         "等级": lv, "说明": why})
        return rows

    def __init__(self, master):
        super().__init__(master)
        self.stop_event = threading.Event()
        self.q = queue.Queue()
        self.scanning = False
        self.alive_count = 0
        self.rows = {}          # IP -> 表格行 id（覆盖刷新用）
        self.last_targets = []
        self._build()

    def _build(self):
        P = {"padx": 12, "pady": 4}

        ttk.Label(self, text="主机扫描（多线程探活）",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=8, sticky="w", padx=12, pady=(12, 10))

        # 第 1 行：目标网段
        ttk.Label(self, text="目标网段:").grid(row=1, column=0, sticky="w", **P)
        self.target_var = tk.StringVar(value=guess_local_network())
        ttk.Entry(self, textvariable=self.target_var, width=20)\
            .grid(row=1, column=1, columnspan=2, sticky="w")

        ttk.Button(self, text="本机网段", width=10,
                   command=lambda: self.target_var.set(guess_local_network()))\
            .grid(row=1, column=3, padx=(14, 2))
        ttk.Button(self, text="仅本机", width=8,
                   command=lambda: self.target_var.set("127.0.0.1"))\
            .grid(row=1, column=4, padx=2)
        ttk.Label(self, text="支持 192.168.1.0/24 · 1-254 · 192.168.1.* · 单个IP",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=5, columnspan=3, sticky="w", padx=(12, 0))

        # 第 2 行：探测方式
        ttk.Label(self, text="探测方式:").grid(row=2, column=0, sticky="w", **P)
        self.method_var = tk.StringVar(value="both")
        mf = ttk.Frame(self)
        mf.grid(row=2, column=1, columnspan=4, sticky="w")
        for i, (k, t) in enumerate([
            ("tcp", "TCP 敲常见端口"),
            ("icmp", "ICMP ping"),
            ("both", "两种都来（推荐）"),
        ]):
            ttk.Radiobutton(mf, text=t, value=k, variable=self.method_var)\
                .grid(row=0, column=i, padx=(0, 10))

        # 第 3 行：线程数 + 超时
        ttk.Label(self, text="线程数:").grid(row=3, column=0, sticky="w", **P)
        self.hthreads_var = tk.IntVar(value=60)
        ttk.Spinbox(self, from_=1, to=300, textvariable=self.hthreads_var, width=8)\
            .grid(row=3, column=1, sticky="w")
        ttk.Label(self, text="超时(秒):").grid(row=3, column=3, sticky="w", padx=(14, 0))
        self.htimeout_var = tk.DoubleVar(value=0.4)
        ttk.Spinbox(self, from_=0.1, to=3.0, increment=0.1,
                    textvariable=self.htimeout_var, width=8).grid(row=3, column=4, sticky="w")

        # 第 4 行：按钮
        bf = ttk.Frame(self)
        bf.grid(row=4, column=0, columnspan=8, sticky="w", padx=12, pady=10)
        ttk.Button(bf, text="开始扫描", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="复制选中 IP", width=12, command=self._on_copy_ip)\
            .grid(row=0, column=2, padx=(16, 3))
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=3, padx=(16, 3))

        # 第 5-6 行：进度 + 状态
        self.hprogress = ttk.Progressbar(self, mode="determinate", length=620)
        self.hprogress.grid(row=5, column=0, columnspan=8, sticky="w", padx=12, pady=(2, 0))
        self.hstatus_var = tk.StringVar(value="就绪 · 默认填的是你本机所在网段")
        ttk.Label(self, textvariable=self.hstatus_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").grid(row=6, column=0, columnspan=8,
                                             sticky="w", padx=12, pady=(2, 6))

        # 第 7 行：结果表格
        self.grid_rowconfigure(7, weight=1)
        self.grid_columnconfigure(6, weight=1)

        self.htree = ttk.Treeview(self, columns=("ip", "name", "ports", "os"),
                                  show="headings", height=9)
        self.htree.heading("ip",    text="IP 地址")
        self.htree.heading("name",  text="主机名")
        self.htree.heading("ports", text="开放端口")
        self.htree.heading("os",    text="推测系统")
        # IP 是固定短内容，不拉伸；主机名 / 开放端口可能很长，随窗口自动变宽
        self.htree.column("ip",    width=130, anchor="center", stretch=False)
        self.htree.column("name",  width=170, minwidth=120)
        self.htree.column("ports", width=280, minwidth=180)
        self.htree.column("os",    width=150, minwidth=110)
        self.htree.grid(row=7, column=0, columnspan=7, sticky="nsew", padx=12, pady=4)

        # 垂直滚动条
        sb = ttk.Scrollbar(self, orient="vertical", command=self.htree.yview)
        sb.grid(row=7, column=7, sticky="ns", pady=4)
        self.htree.configure(yscrollcommand=sb.set)

        # 水平滚动条（列宽不够时把内容拖出来看）
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.htree.xview)
        hsb.grid(row=8, column=0, columnspan=7, sticky="ew", padx=12)
        self.htree.configure(xscrollcommand=hsb.set)

        # 鼠标悬停显示完整内容
        self._attach_tooltip(self.htree, [("ip",), ("name",), ("ports",), ("os",)])
        # 选中哪行，下方详情区就显示哪行（不会自动跳到最近一条）
        self._attach_detail(self.htree)

        # 详情区：主机名和端口列表可能很长，在这里能看全
        ttk.Label(self, text="主机详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .grid(row=9, column=0, columnspan=8, sticky="w", padx=12, pady=(8, 2))
        self.hdetail = tk.Text(self, height=7, width=82, state="disabled",
                               font=("Consolas", 10))
        self.hdetail.grid(row=10, column=0, columnspan=7, sticky="w", padx=12, pady=2)
        self._render_detail(None)

        # 提示 + 合规
        ttk.Label(self, text="💡 扫出的 IP 可以直接填进「端口扫描」继续挖它开了哪些门。",
                  font=("Microsoft YaHei", 9), foreground="#3B6D11")\
            .grid(row=11, column=0, columnspan=8, sticky="w", padx=12, pady=(6, 0))
        ttk.Label(self, text="⚠ 只扫描你自己的网络或已明确授权的目标，未经授权扫描他人主机违法。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=12, column=0, columnspan=8, sticky="w", padx=12, pady=(2, 0))

    # ---- 事件（主线程）----
    def _clear_results(self):
        """手动清空——什么时候清由你决定，程序不会自作主张"""
        for i in self.htree.get_children():
            self.htree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.alive_count = 0
        self.hprogress["value"] = 0
        self.hstatus_var.set("已清空结果")
        self._render_detail(None)

    def _render_detail(self, d):
        """mixin 回调：data 是 scan_hosts 返回的 info 字典，None 表示空"""
        self.hdetail.configure(state="normal")
        self.hdetail.delete("1.0", "end")
        if d is None:
            self.hdetail.insert("end", "请在上方表格中选择一台主机查看详情。")
        else:
            ports = d.get("open_ports") or []
            lines = [("IP 地址", d.get("ip")),
                     ("主机名", d.get("name")),
                     ("推测系统", d.get("os")),
                     ("探测方式", {"tcp": "TCP 敲常见端口", "icmp": "ICMP ping",
                                   "both": "TCP + ICMP 两种都来"}.get(d.get("method"), "—")),
                     ("开放端口数", len(ports))]
            for label, val in lines:
                self.hdetail.insert("end", f"{label:<10}: {val or '—'}\n")
            self.hdetail.insert("end", "开放端口  :\n")
            if ports:
                for p in ports:
                    self.hdetail.insert("end", f"             {p:<6} {service_name(p)}\n")
            else:
                self.hdetail.insert("end", "             —（ping 通，没扫到常见端口）\n")
        self.hdetail.configure(state="disabled")

    def _on_start(self):
        if self.scanning:
            return
        # 先解析目标：写错了直接在开始之前弹窗，不用等扫到一半才发现
        try:
            targets = parse_target(self.target_var.get())
        except ValueError as e:
            messagebox.showwarning("目标格式有误", str(e))
            return

        # 注意：这里不清空！扫完 1-10 再扫 11-20，两台结果会累加在同一张表里。
        # 想重来就点「清空结果」。
        self.last_targets = targets
        self.scanning = True
        self.stop_event.clear()
        self.hprogress["value"] = 0
        self.hstatus_var.set(f"准备扫描 {len(targets)} 个地址 ...")

        threading.Thread(target=self._worker, args=(targets,), daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.scanning:
            self.stop_event.set()
            self.hstatus_var.set("正在停止，请稍候 ...")

    def _on_copy_ip(self):
        sel = self.htree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在表格里选中一行")
            return
        ip = self.htree.item(sel[0], "values")[0]
        self.clipboard_clear()
        self.clipboard_append(ip)
        self.hstatus_var.set(f"已复制 {ip} 到剪贴板")

    # ---- 后台线程：只算，不碰 UI ----
    def _worker(self, targets):
        try:
            scan_hosts(targets,
                       method=self.method_var.get(),
                       max_workers=self.hthreads_var.get(),
                       timeout=self.htimeout_var.get(),
                       stop_event=self.stop_event,
                       progress_cb=lambda d, t: self.q.put(("progress", (d, t), None)),
                       result_cb=lambda info: self.q.put(("host", info, None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询队列后更新 UI ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "progress":
                    d, t = x
                    self.hprogress["value"] = (d / t * 100) if t else 0
                    self.hstatus_var.set(
                        f"扫描中 ... 已测 {d}/{t} 个地址，发现 {self.alive_count} 台存活")
                elif kind == "host":
                    # 覆盖刷新：已存在的 IP 更新、新 IP 插入、这次不通的从表里删掉
                    if x["alive"]:
                        ports = ", ".join(
                            f"{p} {service_name(p).split()[0]}"
                            for p in x["open_ports"][:5]) or "—（ping 通，无常见端口）"
                        vals = (x["ip"], x["name"], ports, x["os"])
                        x.setdefault("method", self.method_var.get())
                        self._put_row(self.rows, x["ip"], vals, x)
                    elif x["ip"] in self.rows:
                        self._drop_row(self.rows, x["ip"])
                    self.alive_count = len(self.rows)
                elif kind == "done":
                    self.scanning = False
                    self.hprogress["value"] = 100
                    self.hstatus_var.set(
                        f"完成 · 表中共 {self.alive_count} 台存活主机"
                        f"（本次扫 {len(self.last_targets)} 个地址）"
                        f" · {datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.scanning = False
                    self.hstatus_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.scanning:
            self.after(60, self._poll)


# ============================================================
# 功能 5（IP 查询 · 地理位置）+ 功能 6（IP 信息查询 · 网络归属）
#
# 这两个功能查的是同一份数据（一次请求同时返回地理和归属信息），
# 只是"看的侧重点"不同：功能 5 看地理，功能 6 看归属。
# 所以共用一个基类 _IpPageBase，子类只定义"显示哪些列 / 哪些字段"。
# ============================================================
class _IpPageBase(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    TITLE = ""
    TIP = ""
    COLUMNS = []        # [(数据key, 表头, 列宽), ...]
    DETAIL_FIELDS = []  # [(数据key, 中文标签), ...]

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}          # IP -> 表格行 id（覆盖刷新，不清空历史）
        self._build()

    def _build(self):
        ttk.Label(self, text=self.TITLE, font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self, text=self.TIP, font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        ttk.Label(self, text="目标:").grid(row=2, column=0, sticky="nw", padx=12, pady=4)
        self.input = tk.Text(self, width=54, height=3, font=("Consolas", 10), wrap="word")
        self.input.grid(row=2, column=1, columnspan=4, sticky="w")
        self.input.insert("1.0", "8.8.8.8")

        bf = ttk.Frame(self)
        bf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="查询", width=10, command=self._on_query)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="查我自己的公网 IP", width=18, command=self._on_self)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=2, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=3, padx=(16, 3))

        ttk.Label(self, text="多个目标用逗号 / 空格 / 换行分隔；也可以直接填域名（会自动 DNS 解析）。"
                             "免费接口限 45 次/分钟，批量会自动限速。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=4, column=0, columnspan=6, sticky="w", padx=12)

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=(8, 0))
        self.status_var = tk.StringVar(value="就绪 · 默认填了 Google 的 8.8.8.8，可直接点查询")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").grid(row=6, column=0, columnspan=6,
                                             sticky="w", padx=12, pady=(2, 6))

        # 结果表格（列由子类决定）
        self.grid_rowconfigure(7, weight=1)
        self.grid_columnconfigure(4, weight=1)

        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=9)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            anchor = "center" if key in ("ip", "country") else "w"
            # 短列固定；长内容列随窗口自动拉伸，避免放大后右侧留空白
            stretch = key not in ("ip", "country")
            self.tree.column(key, width=width, anchor=anchor,
                             stretch=stretch, minwidth=width)
        self.tree.grid(row=7, column=0, columnspan=5, sticky="nsew", padx=12, pady=4)

        # 垂直滚动条
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        sb.grid(row=7, column=5, sticky="ns", pady=4)
        self.tree.configure(yscrollcommand=sb.set)

        # 水平滚动条（解决列宽不够时内容被截断的问题）
        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=8, column=0, columnspan=5, sticky="ew", padx=12)
        self.tree.configure(xscrollcommand=hsb.set)

        # 鼠标悬停显示单元格完整内容
        self._attach_tooltip(self.tree, self.COLUMNS)
        # 选中哪行，下方详情区就显示哪行（不会自动跳到最近一条）
        self._attach_detail(self.tree)

        ttk.Label(self, text="详细信息（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .grid(row=9, column=0, columnspan=6, sticky="w", padx=12, pady=(10, 2))
        self.detail = tk.Text(self, height=8, width=82, state="disabled",
                              font=("Consolas", 10))
        self.detail.grid(row=10, column=0, columnspan=5, sticky="w", padx=12, pady=2)
        self._render_detail(None)

    # ---- 事件（主线程）----
    def _on_query(self):
        if self.busy:
            return
        items = split_ips(self.input.get("1.0", "end"))
        if not items:
            messagebox.showwarning("输入为空", "请填写 IP 或域名（多个用逗号 / 空格 / 换行分隔）")
            return
        self._begin(len(items))
        threading.Thread(target=self._worker, args=(items,), daemon=True).start()
        self.after(60, self._poll)

    def _on_self(self):
        """查发起请求的这一端 = 你家宽带对外的公网 IP"""
        if self.busy:
            return
        self._begin(1)
        self.status_var.set("正在查询本机公网 IP ...")
        threading.Thread(target=self._worker_self, daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _begin(self, n):
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        self.status_var.set(f"开始查询 {n} 个目标 ...")

    # ---- 后台线程 ----
    def _worker(self, items):
        try:
            query_many(items, max_workers=5, stop_event=self.stop_event,
                       result_cb=lambda r: self.q.put(("res", r, None)),
                       progress_cb=lambda d, t: self.q.put(("prog", (d, t), None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    def _worker_self(self):
        self.q.put(("res", query_self(), None))
        self.q.put(("done", None, None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    d, t = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(f"查询中 ... {d}/{t}（免费接口限速中，稍等）")
                elif kind == "res":
                    self._add(x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    self.status_var.set(
                        f"完成 · 表中共 {len(self.rows)} 条 · {datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _cell(self, key, d):
        """把接口返回的英文字段转成表格里要显示的字符串"""
        if key == "latlon":                      # 经纬度拼成一格显示
            lat, lon = d.get("lat"), d.get("lon")
            return f"{lat}, {lon}" if lat is not None else "—"
        v = d.get(key, "")
        return str(v) if v not in (None, "") else "—"

    def _add(self, r):
        if not r["ok"]:
            self.status_var.set(f"× {r['ip'] or '该目标'}：{r['error']}")
            return
        # 接口把"被查的 IP"放在 query 字段里，这里补一个 ip 键，
        # 表格和详细信息就能统一用 "ip" 取值了
        d = dict(r["data"])
        d.setdefault("ip", r["ip"])

        vals = tuple(self._cell(k, d) for k, _, _ in self.COLUMNS)
        self._put_row(self.rows, r["ip"], vals, d)

    def _render_detail(self, d):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if d is None:
            self.detail.insert("end", "请在上方表格中选择一条 IP 查看详情。")
        else:
            for key, label in self.DETAIL_FIELDS:
                self.detail.insert("end", f"{label:<12}: {self._cell(key, d)}\n")
        self.detail.configure(state="disabled")


class IpQueryPage(_IpPageBase):
    """功能 5：IP 查询 —— 侧重地理位置"""
    TITLE = "IP 查询（地理位置）"
    TIP = "查一个 IP 在地球上的哪个位置：国家 / 省州 / 城市 / 经纬度 / 时区。"
    COLUMNS = [("ip", "IP 地址", 125), ("country", "国家/地区", 90),
               ("regionName", "省/州", 100), ("city", "城市", 100),
               ("latlon", "经纬度", 165), ("timezone", "时区", 150),
               ("isp", "运营商", 230)]
    DETAIL_FIELDS = GEO_FIELDS


class IpInfoPage(_IpPageBase):
    """功能 6：IP 信息查询 —— 侧重网络归属"""
    TITLE = "IP 信息查询（网络归属）"
    TIP = "查一个 IP 属于谁：运营商 / 组织机构 / ASN 自治域号 / 机房所在。"
    COLUMNS = [("ip", "IP 地址", 125), ("isp", "运营商 ISP", 230),
               ("org", "组织机构", 280), ("as", "ASN", 230),
               ("country", "国家/地区", 90), ("city", "城市", 100)]
    DETAIL_FIELDS = NET_FIELDS


# ============================================================
# 功能 7：whois 查询
# ============================================================
class WhoisPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 7：查域名的注册信息（注册商 / 注册时间 / 到期 / DNS）"""

    REPORT_SECTION = "whois 查询"

    def report_rows(self):
        """whois 本身是信息收集，定「信息」级；价值在于社工与钓鱼的素材。"""
        rows = []
        for item in self.row_data.values():
            d = item.get("data", {})
            if d.get("_failed"):     # 查询失败不是"发现"，不进报告
                continue
            rows.append({
                "目标": d.get("域名", "—"),
                "发现": f"注册商 {d.get('注册商', '—')}",
                "等级": "信息",
                "说明": f"注册人组织 {d.get('注册人组织', '—')}；"
                        f"过期时间 {d.get('过期时间', '—')}。"
                        f"注册信息可被用于社工与钓鱼，建议开启隐私保护",
            })
        return rows

    COLUMNS = [("域名", "域名", 165), ("注册商", "注册商", 230),
               ("注册人组织", "注册人组织", 200),
               ("创建时间", "创建时间", 110), ("过期时间", "过期时间", 110),
               ("DNS服务器", "DNS 服务器", 240)]
    # 时间列是定长内容，不拉伸；其余长文本列随窗口变宽
    FIXED_COLS = {"创建时间", "过期时间"}

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}          # 域名 -> 行 id（覆盖刷新，不清空历史）
        self.ok_n = 0           # 本次查询成功 / 失败计数（结束时报给用户）
        self.fail_n = 0
        self._build()

    def _build(self):
        ttk.Label(self, text="whois 查询",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self, text="查一个域名是谁注册的、什么时候注册、什么时候到期、用的哪家 DNS。"
                             "属于被动信息收集，全程不碰目标服务器。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        ttk.Label(self, text="目标:").grid(row=2, column=0, sticky="nw", padx=12, pady=4)
        self.input = tk.Text(self, width=54, height=3, font=("Consolas", 10), wrap="word")
        self.input.grid(row=2, column=1, columnspan=4, sticky="w")
        self.input.insert("1.0", "baidu.com")

        bf = ttk.Frame(self)
        bf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="查询", width=10, command=self._on_query)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="填示例", width=10, command=self._fill_demo)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=2, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=3, padx=(16, 3))

        ttk.Label(self, text="多个域名用逗号 / 空格 / 换行分隔；会自动去掉 http:// 和 www. 前缀。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=4, column=0, columnspan=6, sticky="w", padx=12)

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=(8, 0))
        self.status_var = tk.StringVar(value="就绪 · 默认填了 baidu.com，可直接点查询")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").grid(row=6, column=0, columnspan=6,
                                             sticky="w", padx=12, pady=(2, 6))

        # 结果表格
        self.grid_rowconfigure(7, weight=1)
        self.grid_columnconfigure(4, weight=1)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=9)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=width,
                             anchor="center" if key in self.FIXED_COLS else "w",
                             stretch=key not in self.FIXED_COLS)
        # 查询失败的行标红，别让用户以为"什么都没查到"
        self.tree.tag_configure("fail", foreground="#c0392b")
        self.tree.grid(row=7, column=0, columnspan=5, sticky="nsew", padx=12, pady=4)

        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        sb.grid(row=7, column=5, sticky="ns", pady=4)
        self.tree.configure(yscrollcommand=sb.set)

        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=8, column=0, columnspan=5, sticky="ew", padx=12)
        self.tree.configure(xscrollcommand=hsb.set)

        self._attach_tooltip(self.tree, self.COLUMNS)
        # 选中哪行，下方详情区就显示哪行（不会自动跳到最近一条）
        self._attach_detail(self.tree)

        # 下方两个 tab：解析结果 / 原始响应（原始响应是很好的教学材料）
        nb = ttk.Notebook(self)
        nb.grid(row=9, column=0, columnspan=6, sticky="nsew", padx=12, pady=(10, 2))

        f1 = ttk.Frame(nb)
        self.detail = tk.Text(f1, height=10, width=88, state="disabled",
                              font=("Consolas", 10))
        self.detail.pack(fill="both", expand=True, padx=6, pady=6)
        nb.add(f1, text="解析结果")

        f2 = ttk.Frame(nb)
        self.raw_text = tk.Text(f2, height=10, width=88, state="disabled",
                                font=("Consolas", 9), wrap="none")
        rsb = ttk.Scrollbar(f2, orient="vertical", command=self.raw_text.yview)
        self.raw_text.configure(yscrollcommand=rsb.set)
        self.raw_text.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        rsb.pack(side="left", fill="y", pady=6)
        nb.add(f2, text="原始 whois 响应")

        self._render_detail(None)

    # ---- 事件（主线程）----
    def _fill_demo(self):
        self.input.delete("1.0", "end")
        self.input.insert("1.0", "baidu.com, github.com, baidu.cn")

    def _on_query(self):
        if self.busy:
            return
        raw = self.input.get("1.0", "end")
        items = [x.strip() for x in re.split(r"[\s,，;；]+", raw) if x.strip()]
        if not items:
            messagebox.showwarning("输入为空", "请填写域名（多个用逗号 / 空格 / 换行分隔）")
            return
        self._begin(len(items))
        threading.Thread(target=self._worker, args=(items,), daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _begin(self, n):
        self.busy = True
        self.ok_n = 0
        self.fail_n = 0
        self.stop_event.clear()
        self.prog["value"] = 0
        self.status_var.set(f"开始查询 {n} 个域名 ...")

    # ---- 后台线程 ----
    def _worker(self, items):
        try:
            query_whois_many(items, max_workers=3, stop_event=self.stop_event,
                             result_cb=lambda r: self.q.put(("res", r, None)),
                             progress_cb=lambda d, t: self.q.put(("prog", (d, t), None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    d, t = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(f"查询中 ... {d}/{t}（whois 服务器限速中，稍等）")
                elif kind == "res":
                    self._add(x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    self.status_var.set(
                        f"完成 · 成功 {self.ok_n} / 失败 {self.fail_n}"
                        + ("（失败行已标红，点开看原因）" if self.fail_n else "")
                        + f" · {datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    @staticmethod
    def _fmt_time(v):
        """2003-03-17 12:20:05 / 1999-10-11T11:05:17Z → 只留日期，表格里好读"""
        if not v:
            return "—"
        return v[:10] if len(v) > 10 else v

    def _add(self, r):
        if not r["ok"]:
            self.fail_n += 1
            # 失败也要入表：否则用户只看到"什么都没出现"，分不清是查不到还是程序没跑。
            # 标红 + 注册商列写"查询失败"，点开详情能看到具体原因和原始响应。
            vals = []
            for key, _, _ in self.COLUMNS:
                if key == "域名":
                    vals.append(r["domain"])
                elif key == "注册商":
                    vals.append("查询失败")
                else:
                    vals.append("—")
            iid, _ = self._put_row(
                self.rows, r["domain"], vals,
                {"data": {"域名": r["domain"], "_failed": True},
                 "raw": r.get("raw", ""), "error": r.get("error", "")})
            self.tree.item(iid, tags=("fail",))
            self.status_var.set(f"× {r['domain']}：{r['error']}")
            return
        self.ok_n += 1
        d = r["data"]
        vals = []
        for key, _, _ in self.COLUMNS:
            v = d.get(key, "—") or "—"
            vals.append(self._fmt_time(v) if key in self.FIXED_COLS else v)
        self._put_row(self.rows, r["domain"], vals,
                      {"data": d, "raw": r.get("raw", "")})

    def _render_detail(self, item):
        """item 形如 {"data": dict, "raw": str, "error": str}，由 _DetailSelectMixin 传入"""
        d = item["data"] if item else None
        raw = item.get("raw", "") if item else ""
        err = item.get("error", "") if item else ""

        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if d is None:
            self.detail.insert("end", "请在上方表格中选择一条域名查看详情。")
        elif d.get("_failed"):
            # 失败的原因要讲清楚（比如 .edu.cn 不归 CNNIC 管），
            # 否则用户只会看到"查不到"，不知道是自己输错了还是这条路本来就走不通。
            self.detail.insert("end", f"查询失败：{err}\n\n")
            self.detail.insert("end", "常见原因：\n")
            self.detail.insert(
                "end",
                "  · 该域名未注册，或后缀的 whois 数据库不公开\n"
                "    例：.edu.cn 由 CERNET 管理，CNNIC 查不到，会回 "
                "Out of this registry.\n"
                "  · 服务器限流 / 网络不可达，可稍后重试\n"
                "  · 想确认域名是否存在，可改用 DNS 解析（功能 12）\n")
        else:
            for key in WHOIS_FIELDS:
                if key in d:
                    self.detail.insert("end", f"{key:<12}: {d[key]}\n")
        self.detail.configure(state="disabled")

        self.raw_text.configure(state="normal")
        self.raw_text.delete("1.0", "end")
        self.raw_text.insert("end", raw or "（暂无）")
        self.raw_text.configure(state="disabled")


# ============================================================
# 功能 12：子域名爆破
#
# 页面层完全套用已有的模板：
#   后台线程 + 队列 + after 轮询（不卡界面）
#   _DetailSelectMixin（选中哪行看哪行）
#   _TreeTooltipMixin（鼠标悬停看完整内容）
# 这也是这个项目的设计目标：加新功能只需要写"这一功能特有的部分"。
# ============================================================
class SubDomainPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 12：字典 + DNS 解析，扒出目标开了哪些子域名"""

    REPORT_SECTION = "子域名爆破"

    def report_rows(self):
        """泛解析的假货不进报告；悬空 CNAME 和内网泄露才是重点。"""
        rows = []
        for r in self.row_data.values():
            if r.get("wildcard"):
                continue
            lv, why = "信息", "子域名存活"
            if r.get("dangling"):
                lv, why = "高危", "悬空 CNAME：可被抢注接管（子域名劫持）"
            else:
                inner = [ip for ip in r.get("ips", [])
                         if classify_ip(ip) == "private"]
                if inner:
                    lv, why = ("中危",
                               "解析到内网地址 " + ", ".join(inner) +
                               "：DNS 把内网结构暴露了出去")
                elif any(k in r.get("word", "") for k in
                         ("dev", "test", "stage", "uat", "backup", "admin",
                          "debug", "old", "tmp")):
                    lv, why = "中危", "研发 / 测试类子域名，通常防护较弱"
            rows.append({"目标": self.cur_domain or "—",
                         "发现": r.get("host"), "等级": lv, "说明": why})
        return rows

    COLUMNS = [("子域名", "子域名", 155), ("状态", "状态", 170),
               ("IP地址", "IP 地址", 235), ("CNAME", "CNAME 指向", 270)]

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}              # 完整子域名 -> 行 id（覆盖刷新）
        self.words = list(DEFAULT_WORDS)
        self.cur_domain = ""        # 本次爆破的主域名（详情区要用）
        self._build()

    def _build(self):
        P = {"padx": 12, "pady": 4}
        ttk.Label(self, text="子域名爆破",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="用字典逐个拼出子域名去问 DNS，把目标的资产清单挖出来。"
                       "属于被动信息收集 —— 全程只问公开的 DNS 服务器，不碰目标主机一个包。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 参数行 ----
        # 用 Frame + pack 把标签和输入框绑在一起，避免窗口全屏后被列拉伸拆散
        pf = ttk.Frame(self)
        pf.grid(row=2, column=0, columnspan=6, sticky="w", padx=12, pady=4)

        ttk.Label(pf, text="目标域名:").pack(side="left")
        self.domain_var = tk.StringVar(value="baidu.com")
        ttk.Entry(pf, textvariable=self.domain_var, width=26,
                  font=("Consolas", 11)).pack(side="left", padx=(4, 18))

        ttk.Label(pf, text="线程:").pack(side="left")
        self.thread_var = tk.IntVar(value=40)
        ttk.Spinbox(pf, from_=1, to=200, textvariable=self.thread_var,
                    width=6).pack(side="left", padx=(4, 18))

        ttk.Label(pf, text="超时(秒):").pack(side="left")
        self.timeout_var = tk.DoubleVar(value=3.0)
        ttk.Spinbox(pf, from_=1, to=15, increment=0.5,
                    textvariable=self.timeout_var, width=6).pack(side="left", padx=4)

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="开始爆破", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=2, padx=(16, 3))
        ttk.Button(bf, text="加载字典文件", width=14, command=self._on_load_dict)\
            .grid(row=0, column=3, padx=3)
        ttk.Button(bf, text="恢复内置字典", width=14, command=self._on_reset_dict)\
            .grid(row=0, column=4, padx=3)

        self.dict_var = tk.StringVar()
        ttk.Label(self, textvariable=self.dict_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=4, column=0, columnspan=6, sticky="w", padx=12)
        self._refresh_dict_label()

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=(8, 0))
        self.status_var = tk.StringVar(value="就绪 · 默认填了 baidu.com，可直接点「开始爆破」")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=6, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 6))

        # ---- 结果表格 ----
        self.grid_rowconfigure(7, weight=1)
        self.grid_columnconfigure(4, weight=1)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=10)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=130, anchor="w",
                             stretch=True)
        self.tree.grid(row=7, column=0, columnspan=5, sticky="nsew", padx=12, pady=4)

        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        sb.grid(row=7, column=5, sticky="ns", pady=4)
        self.tree.configure(yscrollcommand=sb.set)

        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=8, column=0, columnspan=5, sticky="ew", padx=12)
        self.tree.configure(xscrollcommand=hsb.set)

        self._attach_tooltip(self.tree, self.COLUMNS)
        self._attach_detail(self.tree)

        # ---- 详情区 ----
        ttk.Label(self, text="DNS 详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .grid(row=9, column=0, columnspan=6, sticky="w", padx=12, pady=(10, 2))
        self.detail = tk.Text(self, height=7, width=88, state="disabled",
                              font=("Consolas", 10))
        self.detail.grid(row=10, column=0, columnspan=5, sticky="w", padx=12, pady=2)
        self._render_detail(None)

        ttk.Label(self,
                  text="⚠ 只对自有域名或已授权的测试目标使用；爆破结果只说明名字存在，"
                       "任何进一步访问都必须在授权范围内。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=11, column=0, columnspan=6, sticky="w", padx=12, pady=(4, 0))

    # ---- 字典 ----
    def _refresh_dict_label(self):
        self.dict_var.set(f"当前字典：{len(self.words)} 条"
                          f"（内置字典覆盖网站/邮件/后台/研发/运维/数据库等常见命名）")

    def _on_load_dict(self):
        path = filedialog.askopenfilename(
            title="选择子域名字典",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            words = load_wordlist(path)
        except Exception as e:
            messagebox.showerror("读取失败", f"无法读取字典文件：\n{e}")
            return
        if not words:
            messagebox.showwarning("字典为空", "这个文件里没有可用的条目。")
            return
        self.words = words
        self._refresh_dict_label()
        self.status_var.set(f"已加载外部字典：{len(words)} 条")

    def _on_reset_dict(self):
        self.words = list(DEFAULT_WORDS)
        self._refresh_dict_label()
        self.status_var.set("已恢复内置字典")

    # ---- 事件（主线程）----
    def _on_start(self):
        if self.busy:
            return
        domain = normalize_sub(self.domain_var.get())
        if not domain:
            messagebox.showwarning("输入为空", "请填写目标域名，例如 example.com")
            return
        if not self.words:
            messagebox.showwarning("字典为空", "请先加载或恢复字典。")
            return
        self.cur_domain = domain
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        self.status_var.set(
            f"开始爆破 {domain} · 共 {len(self.words)} 个候选，先做泛解析检测 ...")
        threading.Thread(
            target=self._worker,
            args=(domain, list(self.words), self.thread_var.get(),
                  self.timeout_var.get()), daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    # ---- 后台线程 ----
    def _worker(self, domain, words, threads, timeout):
        try:
            brute(domain, words=words, max_workers=threads, timeout=timeout,
                  stop_event=self.stop_event,
                  result_cb=lambda r: self.q.put(("res", r, None)),
                  progress_cb=lambda d, t: self.q.put(("prog", (d, t), None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    d, t = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(f"爆破中 ... {d}/{t}"
                                        f"（已命中 {len(self.rows)} 条）")
                elif kind == "res":
                    self._add(x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    self.status_var.set(
                        f"完成 · {self.cur_domain} 共命中 {len(self.rows)} 条 · "
                        f"{datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _add(self, r):
        vals = (r["host"], status_of(r),
                ", ".join(r["ips"]) or "—",
                r["cnames"][-1] if r["cnames"] else "—")
        self._put_row(self.rows, r["host"], vals, r)

    def _render_detail(self, r):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if r is None:
            self.detail.insert("end", "请在上方表格中选择一条子域名查看详情。")
        else:
            self.detail.insert("end", f"子域名    : {r['host']}\n")
            self.detail.insert("end", f"状态      : {status_of(r)}\n")
            self.detail.insert("end", f"A 记录    : {', '.join(r['ips']) or '—'}\n")
            if r["cnames"]:
                self.detail.insert("end",
                                   f"CNAME     : {' -> '.join(r['cnames'])}\n")
            else:
                self.detail.insert("end", "CNAME     : —（直连，没走别名）\n")

            # 风险提示：这几条是子域名爆破真正的价值所在
            notes = []
            if r.get("dangling"):
                notes.append("悬空 CNAME：名字存在但解析不出 IP，"
                             "可能被子域名劫持（高危）。")
            if r.get("wildcard"):
                notes.append("IP 与泛解析相同，这个子域名很可能并不存在。")
            privates = [ip for ip in r["ips"] if classify_ip(ip) == "private"]
            if privates:
                notes.append("解析到了内网地址 " + ", ".join(privates) +
                             "：DNS 里暴露内网 IP 属于信息泄露。")
            if notes:
                self.detail.insert("end", "\n风险提示:\n")
                for n in notes:
                    self.detail.insert("end", f"  ⚠ {n}\n")
        self.detail.configure(state="disabled")


# ============================================================
# 功能 2：多线程爬虫（scrape.center 电影信息）
#
# 同样套用项目模板：后台线程 + 队列 + after 轮询 / 选中联动 / 悬停提示。
# 和扫描类功能的区别：这里的"进度"分两个阶段（列表页 → 详情页），
# 且每一部电影会被回调两次（先基本信息，后补剧情简介），靠 _put_row 覆盖刷新。
# ============================================================
class CrawlerPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 2：爬 ssr1.scrape.center 的电影信息"""

    COLUMNS = [("id", "#", 45), ("name_cn", "名称", 145), ("score", "评分", 58),
               ("categories", "分类", 145), ("region", "国家/地区", 125),
               ("duration", "时长", 78), ("publish", "上映时间", 98),
               ("name_en", "英文名", 215)]
    # 短内容列固定，长文本列随窗口拉伸
    FIXED_COLS = {"id", "score", "duration", "publish"}

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}          # 电影 id -> 行 id
        self.movies = []        # 按爬取顺序保存，导出 CSV 用
        self._build()

    def _build(self):
        ttk.Label(self, text="多线程爬虫",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="爬 ssr1.scrape.center（官方爬虫练习站）的电影："
                       "名称 / 评分 / 分类 / 国家 / 时长 / 上映时间，可选再抓剧情简介。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 参数行（套 Frame + pack，全屏时不会被列拉开）----
        pf = ttk.Frame(self)
        pf.grid(row=2, column=0, columnspan=6, sticky="w", padx=12, pady=4)

        ttk.Label(pf, text="页数:").pack(side="left")
        self.pages_var = tk.IntVar(value=TOTAL_PAGES)
        ttk.Spinbox(pf, from_=1, to=TOTAL_PAGES, textvariable=self.pages_var,
                    width=5).pack(side="left", padx=(4, 18))

        ttk.Label(pf, text="线程:").pack(side="left")
        self.thread_var = tk.IntVar(value=8)
        ttk.Spinbox(pf, from_=1, to=16, textvariable=self.thread_var,
                    width=5).pack(side="left", padx=(4, 18))

        ttk.Label(pf, text="超时(秒):").pack(side="left")
        self.timeout_var = tk.DoubleVar(value=15.0)
        ttk.Spinbox(pf, from_=5, to=60, increment=5, textvariable=self.timeout_var,
                    width=5).pack(side="left", padx=(4, 18))

        self.detail_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(pf, text="同时抓详情页（补剧情简介，请求数 ×10）",
                        variable=self.detail_var).pack(side="left")

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="开始爬取", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=2, padx=(16, 3))
        ttk.Button(bf, text="导出 CSV", width=12, command=self._on_export)\
            .grid(row=0, column=3, padx=3)

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=4, column=0, columnspan=6, sticky="w", padx=12, pady=(8, 0))
        self.status_var = tk.StringVar(value="就绪 · 默认抓全部 10 页共 100 部，可直接点「开始爬取」")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 6))

        # ---- 结果表格 ----
        self.grid_rowconfigure(6, weight=1)
        self.grid_columnconfigure(4, weight=1)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=12)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=width,
                             anchor="center" if key in self.FIXED_COLS else "w",
                             stretch=key not in self.FIXED_COLS)
        self.tree.grid(row=6, column=0, columnspan=5, sticky="nsew", padx=12, pady=4)

        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        sb.grid(row=6, column=5, sticky="ns", pady=4)
        self.tree.configure(yscrollcommand=sb.set)

        hsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=7, column=0, columnspan=5, sticky="ew", padx=12)
        self.tree.configure(xscrollcommand=hsb.set)

        self._attach_tooltip(self.tree, self.COLUMNS)
        self._attach_detail(self.tree)

        # ---- 详情区 ----
        ttk.Label(self, text="电影详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .grid(row=8, column=0, columnspan=6, sticky="w", padx=12, pady=(10, 2))
        self.detail = tk.Text(self, height=8, width=88, state="disabled",
                              font=("Consolas", 10), wrap="word")
        self.detail.grid(row=9, column=0, columnspan=5, sticky="w", padx=12, pady=2)
        self._render_detail(None)

        ttk.Label(self,
                  text="⚠ 只爬官方练习站；对真实网站下手前先看 robots.txt 和服务条款，并控制频率。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=10, column=0, columnspan=6, sticky="w", padx=12, pady=(4, 0))

    # ---- 事件（主线程）----
    def _on_start(self):
        if self.busy:
            return
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        pages = self.pages_var.get()
        tip = "含详情页" if self.detail_var.get() else "仅列表页"
        self.status_var.set(f"开始爬取 {pages} 页（{tip}，{self.thread_var.get()} 线程）...")
        threading.Thread(
            target=self._worker,
            args=(pages, self.thread_var.get(), self.timeout_var.get(),
                  self.detail_var.get()), daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self.movies.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _on_export(self):
        if not self.movies:
            messagebox.showwarning("没有数据", "先爬取一些数据再导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出为 CSV", defaultextension=".csv",
            initialfile="movies.csv", filetypes=[("CSV 文件", "*.csv")])
        if not path:
            return
        try:
            save_csv(self.movies, path)
        except Exception as e:
            messagebox.showerror("导出失败", str(e))
            return
        self.status_var.set(f"已导出 {len(self.movies)} 条 → {path}")

    # ---- 后台线程 ----
    def _worker(self, pages, threads, timeout, with_detail):
        try:
            crawl(pages=pages, workers=threads, timeout=timeout,
                  with_detail=with_detail, stop_event=self.stop_event,
                  result_cb=lambda m: self.q.put(("res", m, None)),
                  progress_cb=lambda d, t: self.q.put(("prog", (d, t), None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    d, t = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(f"爬取中 ... {d}/{t}（已获取 {len(self.rows)} 部）")
                elif kind == "res":
                    self._add(x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    self.status_var.set(
                        f"完成 · 共 {len(self.rows)} 部 · {datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _add(self, m):
        vals = (m["id"], m["name_cn"], m["score"], m["categories"],
                m["region"], m["duration"], m["publish"], m["name_en"])
        # crawl 会把同一部电影回调两次（先基本信息，后补简介），
        # 存的是同一个 dict，所以只在首次出现时记进导出列表
        if m["id"] not in self.rows:
            self.movies.append(m)
        self._put_row(self.rows, m["id"], vals, m)

    def _render_detail(self, m):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if m is None:
            self.detail.insert("end", "请在上方表格中选择一部电影查看详情。")
        else:
            for label, key in (("名称", "name_cn"), ("英文名", "name_en"),
                               ("评分", "score"), ("分类", "categories"),
                               ("国家/地区", "region"), ("时长", "duration"),
                               ("上映时间", "publish")):
                self.detail.insert("end", f"{label:<9}: {m[key] or '—'}\n")
            self.detail.insert("end", f"{'详情页':<8}: {m['url']}\n")
            if m["cover"]:
                self.detail.insert("end", f"{'封面':<9}: {m['cover']}\n")
            if m["drama"]:
                self.detail.insert("end", f"\n剧情简介:\n  {m['drama']}\n")
        self.detail.configure(state="disabled")


# ============================================================
# 功能 8：布尔盲注
#
# 两个特殊之处：
#   1. 页面自己管一个本地靶场的启停（target_sqli，只监听 127.0.0.1）
#   2. 猜解是"逐位出结果"的，每猜出一位就往表格加一行，
#      状态栏实时对比"二分法 vs 暴力枚举"的请求数
# ============================================================
class BlindSqliPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 8：布尔盲注 —— 用二分法把数据库内容"问"出来"""

    COLUMNS = [("pos", "位置", 55), ("char", "字符", 60),
               ("code", "ASCII", 70), ("value", "当前已猜出", 320)]
    FIXED_COLS = {"pos", "char", "code"}

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}          # 字符位置 -> 行 id
        self.server = None      # 本地靶场（启动后才有）
        self.cur_expr = ""      # 本次要猜的 SQL 表达式
        self.cur_url = ""
        self.cur_param = "title"
        self.requests = 0
        self._build()

    def _build(self):
        ttk.Label(self, text="布尔盲注（二分法逐位猜解）",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="页面不回显数据、只告诉你「有 / 没有」时，把想偷的东西拆成一大堆是非题，"
                       "用二分法一位一位问出来。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 靶场 ----
        tf = ttk.Frame(self)
        tf.grid(row=2, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(tf, text="本地靶场:").pack(side="left")
        ttk.Button(tf, text="启动", width=8, command=self._on_target_start)\
            .pack(side="left", padx=(4, 3))
        ttk.Button(tf, text="停止", width=8, command=self._on_target_stop)\
            .pack(side="left", padx=3)
        self.target_var = tk.StringVar(value="未启动")
        ttk.Label(tf, textvariable=self.target_var, font=("Consolas", 10),
                  foreground="#3B6D11").pack(side="left", padx=(10, 0))

        # ---- 攻击目标 ----
        gf = ttk.Frame(self)
        gf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(gf, text="目标 URL:").pack(side="left")
        self.url_var = tk.StringVar(value=f"http://127.0.0.1:{DEFAULT_PORT}/search")
        ttk.Entry(gf, textvariable=self.url_var, width=42,
                  font=("Consolas", 10)).pack(side="left", padx=4)

        ef = ttk.Frame(self)
        ef.grid(row=4, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(ef, text="要猜什么:").pack(side="left")
        self.expr_var = tk.StringVar(value=PRESET_TARGETS[2][1])   # 默认 admin 密码
        self.expr_cb = ttk.Combobox(ef, textvariable=self.expr_var, width=58,
                                    values=[e for _, e in PRESET_TARGETS])
        self.expr_cb.pack(side="left", padx=4)
        ttk.Label(ef, text="（可直接选，也可自己写表达式）",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .pack(side="left", padx=(6, 0))

        af = ttk.Frame(self)
        af.grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(af, text="参数名:").pack(side="left")
        self.param_var = tk.StringVar(value="title")
        ttk.Entry(af, textvariable=self.param_var, width=8,
                  font=("Consolas", 10)).pack(side="left", padx=(4, 18))
        ttk.Label(af, text="未命中特征:").pack(side="left")
        self.false_var = tk.StringVar(value="没有找到")
        ttk.Entry(af, textvariable=self.false_var, width=14,
                  font=("Consolas", 10)).pack(side="left", padx=4)
        ttk.Label(af, text="（页面出现这串字 = 条件为假）",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .pack(side="left", padx=(6, 0))

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=6, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="开始猜解", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=2, padx=(16, 3))

        # ---- 结果大字 ----
        rf = ttk.Frame(self)
        rf.grid(row=7, column=0, columnspan=6, sticky="w", padx=12, pady=(4, 2))
        ttk.Label(rf, text="猜解结果:").pack(side="left")
        self.value_var = tk.StringVar(value="—")
        ttk.Label(rf, textvariable=self.value_var, font=("Consolas", 15, "bold"),
                  foreground="#3B6D11").pack(side="left", padx=10)

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=8, column=0, columnspan=6, sticky="w", padx=12, pady=(6, 0))
        self.status_var = tk.StringVar(value="就绪 · 先点「启动」起靶场，再点「开始猜解」")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=9, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 6))

        # ---- 表格 + 详情区：可上下拖拽的分隔窗格 ----
        # 上 pane 默认占 3/4，下 pane 默认占 1/4；中间 sash 可上下拖动
        self.grid_rowconfigure(10, weight=1)
        self.grid_columnconfigure(5, weight=1)
        self.paned = ttk.PanedWindow(self, orient="vertical")
        self.paned.grid(row=10, column=0, columnspan=6, sticky="nsew",
                        padx=12, pady=4)

        # 上 pane：逐位过程表
        top = ttk.Frame(self.paned)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(top, columns=cols, show="headings", height=8)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=width,
                             anchor="center" if key in self.FIXED_COLS else "w",
                             stretch=key not in self.FIXED_COLS)
        self.tree.grid(row=0, column=0, sticky="nsew")
        top.grid_rowconfigure(0, weight=1)
        top.grid_columnconfigure(0, weight=1)

        sb = ttk.Scrollbar(top, orient="vertical", command=self.tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=sb.set)

        hsb = ttk.Scrollbar(top, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=1, column=0, sticky="ew")
        self.tree.configure(xscrollcommand=hsb.set)

        self._attach_tooltip(self.tree, self.COLUMNS)
        self._attach_detail(self.tree)

        # 下 pane：选中某一位的解释
        bottom = ttk.Frame(self.paned)
        ttk.Label(bottom, text="这一位是怎么问出来的（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .pack(anchor="w", pady=(2, 4))
        self.detail = tk.Text(bottom, height=4, state="disabled",
                              font=("Consolas", 10), wrap="word")
        self.detail.pack(fill="both", expand=True)
        self._render_detail(None)

        self.paned.add(top, weight=3)
        self.paned.add(bottom, weight=1)

        # 页面第一次显示时把 sash 放到 75% 处，让详情区初始占 1/4
        def _set_initial_sash(event=None):
            if getattr(self, "_sash_set", False):
                return
            h = self.paned.winfo_height()
            if h > 100:
                self.paned.sashpos(0, int(h * 0.75))
                self._sash_set = True
        self._sash_set = False
        self.paned.bind("<Configure>", _set_initial_sash)

        ttk.Label(self,
                  text="⚠ 只用本页自带的本地靶场（127.0.0.1）或你拿到书面授权的测试环境。"
                       "对不属于自己的系统做这件事违法。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=11, column=0, columnspan=6, sticky="w", padx=12, pady=(4, 0))

    # ---- 靶场 ----
    def _on_target_start(self):
        if self.server:
            self.status_var.set("靶场已经在运行了")
            return
        try:
            self.server = start_server(DEFAULT_PORT)
        except Exception as e:
            messagebox.showerror("启动失败",
                                 f"端口 {DEFAULT_PORT} 可能被占用：\n{e}")
            return
        url = f"http://127.0.0.1:{DEFAULT_PORT}"
        self.target_var.set(f"已启动  {url}")
        self.url_var.set(f"{url}/search")
        self.status_var.set(f"靶场已启动：{url}  ← 也可以在浏览器里打开手动试")

    def _on_target_stop(self):
        if not self.server:
            return
        self.server.shutdown()
        self.server = None
        self.target_var.set("已停止")
        self.status_var.set("靶场已停止")

    # ---- 攻击 ----
    def _on_start(self):
        if self.busy:
            return
        url = self.url_var.get().strip()
        expr = self.expr_var.get().strip()
        if not url or not expr:
            messagebox.showwarning("信息不全", "请填写目标 URL 和要猜的表达式")
            return
        self.cur_url, self.cur_expr = url, expr
        self.cur_param = self.param_var.get().strip() or "title"
        self.requests = 0
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        self.value_var.set("（猜解中…）")
        self.status_var.set("正在问出目标长度 ...")
        threading.Thread(
            target=self._worker,
            args=(url, expr, self.cur_param, self.false_var.get().strip()),
            daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.requests = 0
        self.value_var.set("—")
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _worker(self, url, expr, param, false_text):
        try:
            r = blind_query(
                url, expr, param=param, false_text=false_text,
                stop_event=self.stop_event,
                progress_cb=lambda p, l, v: self.q.put(("char", (p, l, v), None)),
                step_cb=lambda s: self.q.put(("step", s, None)))
            self.q.put(("done", r, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "step":
                    self.requests += 1
                    self.status_var.set(
                        f"已发送 {self.requests} 次请求 "
                        f"（逐字符暴力枚举大约需要 {brute_cost(6)} 次起）")
                elif kind == "char":
                    pos, length, value = x
                    self.prog["value"] = pos / length * 100 if length else 0
                    self.value_var.set(value)
                    self._add_char(pos, value)
                    self.status_var.set(
                        f"第 {pos}/{length} 位 · 已发送 {self.requests} 次请求")
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    if x["ok"]:
                        self.value_var.set(x["value"])
                        self.status_var.set(
                            f"完成 · 长度 {x['length']} · 共 {x['requests']} 次请求 "
                            f"（暴力枚举约需 {brute_cost(x['length'])} 次）· "
                            f"{datetime.now():%H:%M:%S}")
                    else:
                        self.value_var.set("（失败）")
                        self.status_var.set(f"失败：{x['error']}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.value_var.set("（出错）")
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _add_char(self, pos, value):
        ch = value[pos - 1]
        vals = (pos, ch, ord(ch), value)
        data = {"pos": pos, "char": ch, "code": ord(ch),
                "value": value, "expr": self.cur_expr,
                "param": self.cur_param}
        self._put_row(self.rows, pos, vals, data)

    def _render_detail(self, d):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if d is None:
            self.detail.insert("end", "请在上方表格中选择一行，看这一位是怎么问出来的。")
        else:
            pos, ch, code = d["pos"], d["char"], d["code"]
            expr = d["expr"]
            self.detail.insert("end", f"第 {pos} 位 = '{ch}'  (ASCII {code})\n\n")
            self.detail.insert("end", "后端 SQL 是（故意写错的拼接）：\n")
            self.detail.insert("end", "  SELECT * FROM movies WHERE title LIKE '%<输入>%'\n\n")
            self.detail.insert("end", "问「这一位 >= 某个值」时发出的输入：\n")
            self.detail.insert("end", "  " + build_payload(
                f"unicode(substr({expr},{pos},1))>={code}") + "\n\n")
            self.detail.insert("end", f"拼进 SQL 后等价于：\n  ... AND "
                                      f"(unicode(substr({expr},{pos},1))>={code}) -- \n\n")
            self.detail.insert("end", "条件为真 → 页面显示「找到」；为假 → 「没有找到」。\n")
            self.detail.insert("end", f"二分法在 32~126 之间收敛，"
                                      f"问出这一位只需约 7 次请求（暴力要 ~48 次）。")
        self.detail.configure(state="disabled")


# ============================================================
# 功能 9：数据库脱库（布尔盲注拖库）
#
# 与功能 8 的关系：功能 8 是"问出一个值"，功能 9 是"把整张表问出来"。
# 流程三步：问行数 → 问列名（解析 CREATE TABLE）→ 逐行逐列问值。
#
# 表格的列是**动态**的：拿到列名之前只有一个占位列，
# 拿到之后用 tree.configure(columns=...) 重配，再逐格把值填进去。
# 这样能直观看到"数据一格一格被偷出来"的过程。
# ============================================================
class DumpPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 9：通过布尔盲注把整张表拖出来并导出"""

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.server = None      # 本地靶场（启动后才有）
        self.rows = {}          # 行索引 -> 表格行 id
        self.row_values = {}    # 行索引 -> {列名: 值}
        self.columns = []       # 拖出来的列名（拿到之前是空的）
        self.requests = 0
        self.cost = None        # 成本对比（拖完才知道）
        self._build()

    def _build(self):
        ttk.Label(self, text="数据库脱库（盲注拖库）",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="拿不到数据库账号密码时，只能通过 Web 注入点把整张表一格一格问出来。"
                       "先看请求数：有回显 3 次 vs 无回显 1000+ 次。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 靶场（和功能 8 同一个）----
        tf = ttk.Frame(self)
        tf.grid(row=2, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(tf, text="本地靶场:").pack(side="left")
        ttk.Button(tf, text="启动", width=8, command=self._on_target_start)\
            .pack(side="left", padx=(4, 3))
        ttk.Button(tf, text="停止", width=8, command=self._on_target_stop)\
            .pack(side="left", padx=3)
        self.target_var = tk.StringVar(value="未启动")
        ttk.Label(tf, textvariable=self.target_var, font=("Consolas", 10),
                  foreground="#3B6D11").pack(side="left", padx=(10, 0))

        # ---- 参数 ----
        gf = ttk.Frame(self)
        gf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(gf, text="目标 URL:").pack(side="left")
        self.url_var = tk.StringVar(value=f"http://127.0.0.1:{DEFAULT_PORT}/search")
        ttk.Entry(gf, textvariable=self.url_var, width=42,
                  font=("Consolas", 10)).pack(side="left", padx=4)

        ef = ttk.Frame(self)
        ef.grid(row=4, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(ef, text="表名:").pack(side="left")
        self.table_var = tk.StringVar(value="users")
        ttk.Entry(ef, textvariable=self.table_var, width=12,
                  font=("Consolas", 10)).pack(side="left", padx=(4, 18))
        ttk.Label(ef, text="参数名:").pack(side="left")
        self.param_var = tk.StringVar(value="title")
        ttk.Entry(ef, textvariable=self.param_var, width=8,
                  font=("Consolas", 10)).pack(side="left", padx=(4, 18))
        ttk.Label(ef, text="最多拖:").pack(side="left")
        self.max_var = tk.IntVar(value=20)
        ttk.Spinbox(ef, from_=1, to=200, textvariable=self.max_var,
                    width=5).pack(side="left", padx=(4, 4))
        ttk.Label(ef, text="行", font=("Microsoft YaHei", 9)).pack(side="left")

        af = ttk.Frame(self)
        af.grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(af, text="未命中特征:").pack(side="left")
        self.false_var = tk.StringVar(value="没有找到")
        ttk.Entry(af, textvariable=self.false_var, width=14,
                  font=("Consolas", 10)).pack(side="left", padx=4)
        ttk.Label(af, text="（页面出现这串字 = 条件为假）",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .pack(side="left", padx=(6, 0))

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=6, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="开始脱库", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=2, padx=(16, 3))
        ttk.Button(bf, text="导出 CSV", width=12, command=self._on_export)\
            .grid(row=0, column=3, padx=3)

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=7, column=0, columnspan=6, sticky="w", padx=12, pady=(6, 0))
        self.status_var = tk.StringVar(value="就绪 · 先点「启动」起靶场，再点「开始脱库」")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=8, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 6))

        # ---- 表格 + 详情区：可上下拖拽的分隔窗格（同功能 8）----
        self.grid_rowconfigure(9, weight=1)
        self.grid_columnconfigure(5, weight=1)
        self.paned = ttk.PanedWindow(self, orient="vertical")
        self.paned.grid(row=9, column=0, columnspan=6, sticky="nsew",
                        padx=12, pady=4)

        top = ttk.Frame(self.paned)
        # 列还没问出来，先放一个占位列
        self.tree = ttk.Treeview(top, columns=("__wait",), show="headings",
                                 height=10)
        self.tree.heading("__wait", text="等待开始（点击「开始脱库」后会先问出表结构）")
        self.tree.column("__wait", width=560, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        top.grid_rowconfigure(0, weight=1)
        top.grid_columnconfigure(0, weight=1)

        sb = ttk.Scrollbar(top, orient="vertical", command=self.tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=sb.set)

        hsb = ttk.Scrollbar(top, orient="horizontal", command=self.tree.xview)
        hsb.grid(row=1, column=0, sticky="ew")
        self.tree.configure(xscrollcommand=hsb.set)

        self._attach_detail(self.tree)

        bottom = ttk.Frame(self.paned)
        ttk.Label(bottom, text="这一行的完整数据（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .pack(anchor="w", pady=(2, 4))
        self.detail = tk.Text(bottom, height=4, state="disabled",
                              font=("Consolas", 10), wrap="word")
        self.detail.pack(fill="both", expand=True)
        self._render_detail(None)

        self.paned.add(top, weight=3)
        self.paned.add(bottom, weight=1)

        def _set_initial_sash(event=None):
            if getattr(self, "_sash_set", False):
                return
            h = self.paned.winfo_height()
            if h > 100:
                self.paned.sashpos(0, int(h * 0.75))
                self._sash_set = True
        self._sash_set = False
        self.paned.bind("<Configure>", _set_initial_sash)

        self.cost_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.cost_var,
                  font=("Microsoft YaHei", 9), foreground="#3B6D11")\
            .grid(row=10, column=0, columnspan=6, sticky="w", padx=12, pady=(6, 0))

        ttk.Label(self,
                  text="⚠ 只对自有靶场或书面授权的目标使用。"
                       "未经授权拖走他人数据库，在中国构成《刑法》285 条"
                       "非法获取计算机信息系统数据罪。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=11, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 0))

    # ---- 靶场 ----
    def _on_target_start(self):
        if self.server:
            self.status_var.set("靶场已经在运行了")
            return
        try:
            self.server = start_server(DEFAULT_PORT)
        except Exception as e:
            messagebox.showerror("启动失败",
                                 f"端口 {DEFAULT_PORT} 可能被占用：\n{e}")
            return
        url = f"http://127.0.0.1:{DEFAULT_PORT}"
        self.target_var.set(f"已启动  {url}")
        self.url_var.set(f"{url}/search")
        self.status_var.set(f"靶场已启动：{url}")

    def _on_target_stop(self):
        if not self.server:
            return
        self.server.shutdown()
        self.server = None
        self.target_var.set("已停止")
        self.status_var.set("靶场已停止")

    # ---- 表格列：拿到列名后重配 ----
    def _setup_columns(self, cols):
        self.columns = list(cols)
        self.tree.configure(columns=self.columns, show="headings")
        for c in self.columns:
            self.tree.heading(c, text=c)
            # id 这类短列固定宽，其余随窗口拉伸
            short = c.lower() in ("id", "no", "seq")
            w = 60 if short else 150
            self.tree.column(c, width=w, minwidth=w, anchor="w",
                             stretch=not short)
        self._attach_tooltip(self.tree, [(c,) for c in self.columns])

    # ---- 攻击 ----
    def _on_start(self):
        if self.busy:
            return
        url = self.url_var.get().strip()
        table = self.table_var.get().strip()
        if not url or not table:
            messagebox.showwarning("信息不全", "请填写目标 URL 和表名")
            return
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        self.requests = 0
        self.cost = None
        self.cost_var.set("")
        self.status_var.set("正在问表结构 ...")
        threading.Thread(
            target=self._worker,
            args=(url, table, self.param_var.get().strip() or "title",
                  self.false_var.get().strip(), self.max_var.get()),
            daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self.row_values.clear()
        self._clear_row_data()
        self.prog["value"] = 0
        self.requests = 0
        self.cost = None
        self.cost_var.set("")
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _on_export(self):
        if not self.row_values or not self.columns:
            messagebox.showwarning("没有数据", "先脱库再导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出为 CSV", defaultextension=".csv",
            initialfile=f"{self.table_var.get().strip() or 'dump'}.csv",
            filetypes=[("CSV 文件", "*.csv")])
        if not path:
            return
        rows = [self.row_values[i] for i in sorted(self.row_values)]
        try:
            save_dump_csv(rows, self.columns, path)
        except Exception as e:
            messagebox.showerror("导出失败", str(e))
            return
        self.status_var.set(f"已导出 {len(rows)} 行 → {path}")

    # ---- 后台线程 ----
    def _worker(self, url, table, param, false_text, max_rows):
        try:
            res = dump_table(
                url, table, param=param, false_text=false_text,
                max_rows=max_rows, stop_event=self.stop_event,
                progress_cb=lambda s, d, t, m: self.q.put(("prog", (s, d, t, m), None)),
                cols_cb=lambda c: self.q.put(("cols", c, None)),
                cell_cb=lambda i, c, v, r: self.q.put(("cell", (i, c, v, r), None)))
            self.q.put(("done", res, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    stage, d, t, msg = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(f"[{stage}] {msg}")
                elif kind == "cols":
                    self._setup_columns(x)      # 拿到列名 → 动态建表格列
                elif kind == "cell":
                    self._on_cell(*x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    if x["ok"]:
                        self.cost = estimate_cost(len(x["rows"]),
                                                  len(x["columns"]))
                        self.status_var.set(
                            f"完成 · 拖出 {len(x['rows'])} 行 × "
                            f"{len(x['columns'])} 列 · "
                            f"共 {x['requests']} 次请求 · {datetime.now():%H:%M:%S}")
                        self._show_cost(x)
                    else:
                        self.status_var.set(f"失败：{x['error']}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _on_cell(self, i, col, val, req):
        """每问出一格就更新表格 —— 数据是一格一格被偷出来的"""
        self.requests = req
        row = self.row_values.setdefault(i, {c: "" for c in self.columns})
        row[col] = val
        vals = tuple(row.get(c, "") for c in self.columns)
        self._put_row(self.rows, i, vals, dict(row))

    def _show_cost(self, res):
        """拖完后给出成本对比 —— 这是本功能最有价值的一行字"""
        n, m = len(res["rows"]), len(res["columns"])
        c = estimate_cost(n, m)
        self.cost_var.set(
            f"成本对比：拖 {n} 行 × {m} 列 —— 有回显(UNION) 约 {c['union']} 次请求 · "
            f"盲注二分 约 {c['binary']} 次 · 盲注暴力 约 {c['brute']} 次"
            f"（本次实际 {res['requests']} 次）")

    def _render_detail(self, d):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if not d:
            self.detail.insert("end", "请在上方表格中选择一行查看完整数据。")
        else:
            self.detail.insert("end", "这一行的完整数据：\n\n")
            for k in self.columns:
                self.detail.insert("end", f"  {k:<12}: {d.get(k, '')}\n")
            self.detail.insert(
                "end",
                f"\n整张表已发送 {self.requests} 次 HTTP 请求。\n"
                "如果页面会回显数据（UNION 注入），同样的结果只要几次请求。\n"
                "「多打印一行字」和「不打印」，攻击成本差两个数量级。")
        self.detail.configure(state="disabled")


# ============================================================
# 功能 10：后门控制（受控端 + 控制端都在本机 127.0.0.1）
#
# 页面同时提供两端，方便对照理解：
#   受控端 = 被植入后门的那台机器（监听、执行命令、收发文件）
#   控制端 = 攻击者的 C2（连上去发指令）
# 所有操作（连接/命令/传文件）都走"后台线程 + 队列 + after 轮询"，
# 避免 socket 阻塞把界面卡死。
# ============================================================
class BackdoorPage(ttk.Frame):
    """功能 10：本机演示 C2 通信原理"""

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.server = None      # 受控端
        self.client = None      # 控制端
        self.busy = False
        self.connected = False
        self._build()

    def _build(self):
        ttk.Label(self, text="后门控制（C2 通信演示）",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="受控端和控制端都在你这台机器上，受控端只监听 127.0.0.1，"
                       "外部连不进来。目的是看懂木马怎么被远程操控、以及怎么发现它。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 受控端 ----
        vf = ttk.LabelFrame(self, text="受控端（被控机器）")
        vf.grid(row=2, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Button(vf, text="启动", width=10, command=self._on_server_start)\
            .pack(side="left", padx=(8, 4), pady=6)
        ttk.Button(vf, text="停止", width=10, command=self._on_server_stop)\
            .pack(side="left", padx=4, pady=6)
        self.server_var = tk.StringVar(value="未启动")
        ttk.Label(vf, textvariable=self.server_var, font=("Consolas", 9),
                  foreground="#3B6D11").pack(side="left", padx=(12, 0))

        # ---- 控制端 ----
        cf = ttk.LabelFrame(self, text="控制端（攻击者 / C2）")
        cf.grid(row=3, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Label(cf, text="地址:").pack(side="left", padx=(8, 2))
        self.host_var = tk.StringVar(value=BACKDOOR_HOST)
        ttk.Entry(cf, textvariable=self.host_var, width=14,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Label(cf, text="端口:").pack(side="left", padx=(10, 2))
        self.port_var = tk.IntVar(value=BACKDOOR_PORT)
        ttk.Entry(cf, textvariable=self.port_var, width=7,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Button(cf, text="连接", width=10, command=self._on_connect)\
            .pack(side="left", padx=(14, 4), pady=6)
        ttk.Button(cf, text="断开", width=10, command=self._on_disconnect)\
            .pack(side="left", padx=4)
        self.client_var = tk.StringVar(value="未连接")
        ttk.Label(cf, textvariable=self.client_var, font=("Consolas", 9),
                  foreground="#888780").pack(side="left", padx=(12, 0))

        # ---- 命令 ----
        mf = ttk.LabelFrame(self, text="远程执行命令（工作目录 = 沙箱）")
        mf.grid(row=4, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        self.cmd_var = tk.StringVar()
        cmds = preset_commands()
        self.cmd_desc = dict(cmds)
        cb = ttk.Combobox(mf, textvariable=self.cmd_var, width=44,
                          values=[c for c, _ in cmds])
        cb.pack(side="left", padx=(8, 6), pady=6)
        self.desc_var = tk.StringVar(value="可直接选，也可自己输入命令")
        cb.bind("<<ComboboxSelected>>",
                lambda e: self.desc_var.set(
                    self.cmd_desc.get(self.cmd_var.get(), "")))
        ttk.Button(mf, text="执行", width=10, command=self._on_cmd)\
            .pack(side="left", padx=4)
        ttk.Label(mf, textvariable=self.desc_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").pack(side="left", padx=(8, 0))

        # ---- 文件 ----
        ff = ttk.LabelFrame(self, text="文件传输（受沙箱限制，已做路径穿越防护）")
        ff.grid(row=5, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Label(ff, text="文件名:").pack(side="left", padx=(8, 2))
        self.file_var = tk.StringVar(value="demo.txt")
        ttk.Entry(ff, textvariable=self.file_var, width=26,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Button(ff, text="下载到本地", width=12, command=self._on_download)\
            .pack(side="left", padx=(12, 4), pady=6)
        ttk.Button(ff, text="上传文件", width=10, command=self._on_upload)\
            .pack(side="left", padx=4)

        # ---- 输出 + 受控端日志（可拖拽分隔）----
        self.grid_rowconfigure(6, weight=1)
        self.grid_columnconfigure(5, weight=1)
        self.paned = ttk.PanedWindow(self, orient="vertical")
        self.paned.grid(row=6, column=0, columnspan=6, sticky="nsew",
                        padx=12, pady=6)

        top = ttk.Frame(self.paned)
        ttk.Label(top, text="命令输出", font=("Microsoft YaHei", 10, "bold"))\
            .pack(anchor="w", pady=(2, 2))
        of = ttk.Frame(top)
        of.pack(fill="both", expand=True)
        self.output = tk.Text(of, height=10, state="disabled", wrap="word",
                              font=("Consolas", 10))
        self.output.pack(side="left", fill="both", expand=True)
        ttk.Scrollbar(of, orient="vertical", command=self.output.yview)\
            .pack(side="left", fill="y")
        self.output.tag_configure("cmd", foreground="#3B6D11")
        self.output.tag_configure("err", foreground="#A32D2D")
        self.output.tag_configure("info", foreground="#888780")

        bottom = ttk.Frame(self.paned)
        ttk.Label(bottom, text="受控端日志（后门是会留痕的）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .pack(anchor="w", pady=(2, 2))
        lf = ttk.Frame(bottom)
        lf.pack(fill="both", expand=True)
        self.log_text = tk.Text(lf, height=4, state="disabled", wrap="word",
                                font=("Consolas", 9))
        self.log_text.pack(side="left", fill="both", expand=True)
        ttk.Scrollbar(lf, orient="vertical", command=self.log_text.yview)\
            .pack(side="left", fill="y")

        self.paned.add(top, weight=3)
        self.paned.add(bottom, weight=1)

        def _set_initial_sash(event=None):
            if getattr(self, "_sash_set", False):
                return
            h = self.paned.winfo_height()
            if h > 100:
                self.paned.sashpos(0, int(h * 0.75))
                self._sash_set = True
        self._sash_set = False
        self.paned.bind("<Configure>", _set_initial_sash)

        ttk.Label(self,
                  text="⚠ 后门是恶意软件。在他人设备上植入或传播违反《刑法》285 条。"
                       "本演示全程只在 127.0.0.1 上「自己控制自己」，请勿用于任何其他用途。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=7, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 0))

        self._append(
            "用法：先点「启动」起受控端 → 点「连接」→ 再执行命令。\n"
            "这是正向连接（受控端监听、控制端连入）。真实木马多用反向连接：\n"
            "受控端主动连出来，因为防火墙默认拦「外→内」、放行「内→外」。\n\n",
            "info")

    # ---- 输出 ----
    def _append(self, text, tag=None):
        self.output.configure(state="normal")
        self.output.insert("end", text, tag)
        self.output.see("end")
        self.output.configure(state="disabled")

    def _append_log(self, text):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    # ---- 异步辅助：所有 socket 操作都放后台线程 ----
    def _async(self, fn):
        if self.busy:
            return
        self.busy = True

        def run():
            try:
                fn()
            except Exception as e:
                self.q.put(("error", str(e), None))
            finally:
                self.q.put(("idle", None, None))

        threading.Thread(target=run, daemon=True).start()
        self.after(60, self._poll)

    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "idle":
                    self.busy = False
                elif kind == "error":
                    self._append(f"出错：{x}\n", "err")
                elif kind == "log":
                    self._append_log(x + "\n")
                elif kind == "conn":
                    self.client_var.set(f"已连接 {x.get('host', '')}")
                    self._append(
                        f"已连上受控端：{x.get('host','')} | "
                        f"{x.get('os','')} | 沙箱 {x.get('root','')}\n", "info")
                elif kind == "cmdout":
                    self._on_cmd_result(x)
                elif kind == "get":
                    self._on_get_result(*x)
                elif kind == "put":
                    self._on_put_result(*x)
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    # ---- 受控端 ----
    def _on_server_start(self):
        if self.server:
            self._append("受控端已经在运行\n", "info")
            return
        try:
            self.server = BackdoorServer(
                host=self.host_var.get().strip() or BACKDOOR_HOST,
                port=self.port_var.get(),
                log_cb=lambda line: self.q.put(("log", line, None)))
            addr = self.server.start()
        except Exception as e:
            messagebox.showerror("启动失败", f"端口可能被占用：\n{e}")
            self.server = None
            return
        self.server_var.set(f"已启动 {addr}   沙箱 {self.server.root}")
        self._append(f"受控端已启动：{addr}\n沙箱目录：{self.server.root}\n", "info")

    def _on_server_stop(self):
        if not self.server:
            return
        self.server.stop()
        self.server = None
        self.server_var.set("已停止")
        self._append("受控端已停止\n", "info")

    # ---- 控制端 ----
    def _on_connect(self):
        if self.connected:
            return
        host = self.host_var.get().strip() or BACKDOOR_HOST
        port = self.port_var.get()

        def job():
            self.client = BackdoorClient()
            hello = self.client.connect(host, port)
            self.connected = True
            self.q.put(("conn", hello, None))

        self._append(f"正在连接 {host}:{port} ...\n", "info")
        self._async(job)

    def _on_disconnect(self):
        if self.client:
            self.client.close()
            self.client = None
        self.connected = False
        self.client_var.set("未连接")
        self._append("已断开\n", "info")

    def _on_cmd(self):
        if not self.connected:
            messagebox.showwarning("未连接", "先启动受控端并点「连接」。")
            return
        cmd = self.cmd_var.get().strip()
        if not cmd:
            return

        def job():
            self.q.put(("cmdout", self.client.cmd(cmd), None))

        self._append(f"> {cmd}\n", "cmd")
        self._async(job)

    def _on_cmd_result(self, r):
        if r.get("ok"):
            if r.get("out"):
                self._append(r["out"])
            if r.get("err"):
                self._append(r["err"], "err")
            self._append(f"[退出码 {r.get('code')}]\n", "info")
        else:
            self._append(f"执行失败：{r.get('err') or r.get('msg', '未知')}\n", "err")

    def _on_download(self):
        if not self.connected:
            messagebox.showwarning("未连接", "先启动受控端并点「连接」。")
            return
        name = self.file_var.get().strip()
        if not name:
            return

        def job():
            self.q.put(("get", (name, self.client.get(name)), None))

        self._async(job)

    def _on_get_result(self, name, r):
        if not r.get("ok"):
            self._append(f"下载失败：{r.get('msg', '未知')}\n", "err")
            return
        data = base64.b64decode(r["data_b64"])
        # 文件对话框必须在主线程弹，所以放在这里而不是后台线程
        path = filedialog.asksaveasfilename(title="保存到",
                                            initialfile=name)
        if not path:
            self._append("已取消保存\n", "info")
            return
        with open(path, "wb") as f:
            f.write(data)
        self._append(f"已下载 {name}（{len(data)} 字节）→ {path}\n", "info")

    def _on_upload(self):
        if not self.connected:
            messagebox.showwarning("未连接", "先启动受控端并点「连接」。")
            return
        path = filedialog.askopenfilename(title="选择要上传的文件")
        if not path:
            return
        name = os.path.basename(path)

        def job():
            with open(path, "rb") as f:
                data = f.read()
            self.q.put(("put", (name, self.client.put(name, data)), None))

        self._async(job)

    def _on_put_result(self, name, r):
        if r.get("ok"):
            self._append(f"已上传 {name}（{r.get('size')} 字节）到沙箱\n", "info")
            self.file_var.set(name)
        else:
            self._append(f"上传失败：{r.get('msg', '未知')}\n", "err")


# ============================================================
# ============================================================
# 功能 11：SSH 暴力破解（自带本地靶场）
# ============================================================
class SshBrutePage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 11：SSH 字典暴破。目标默认是自带的本地靶场。"""

    REPORT_SECTION = "SSH 暴破"

    def report_rows(self):
        """只有真正破解成功的才值得进报告 —— 失败的尝试属于噪音。"""
        # host_var/port_var 的 .get() 是在报告页（主线程）调用的，不违反 tkinter 铁律
        rows = []
        for r in self.hits:
            rows.append({
                "目标": f"{self.host_var.get()}:{self.port_var.get()}",
                "发现": f"{r['username']} / {r['password']}",
                "等级": "高危",
                "说明": "弱口令可直接登录 SSH，攻击者能完整接管这台机器",
            })
        return rows

    COLUMNS = [
        ("user", "用户名", 90),
        ("password", "尝试的密码", 140),
        ("status", "结果", 90),
        ("elapsed", "耗时", 70),
        ("msg", "说明", 280),
    ]
    FIXED_COLS = {"user", "status", "elapsed"}

    STATUS_TEXT = {
        ST_SUCCESS: "✓ 命中",
        ST_FAILED: "密码错误",
        ST_BLOCKED: "疑似封禁",
        ST_ERROR: "连接错误",
    }
    STATUS_TAG = {
        ST_SUCCESS: "hit",
        ST_FAILED: "dim",
        ST_BLOCKED: "warn",
        ST_ERROR: "bad",
    }

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.target = None          # 本地靶场实例
        self.passwords = list(BUILTIN_PASSWORDS)
        self.rows = {}
        self.hits = []
        self.started_at = 0.0
        self._build()

    def _build(self):
        ttk.Label(self, text="SSH 暴力破解",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="拿密码字典逐个去试 SSH 登录。它不破解任何加密算法，"
                       "靠的是人爱用弱密码。默认打的是本页自带的本地靶场（127.0.0.1）。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 本地靶场 ----
        tf = ttk.LabelFrame(self, text="本地靶场（推荐：一键启动，只监听 127.0.0.1）")
        tf.grid(row=2, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Button(tf, text="启动靶场", width=11, command=self._on_target_start)\
            .pack(side="left", padx=(8, 4), pady=6)
        ttk.Button(tf, text="停止", width=8, command=self._on_target_stop)\
            .pack(side="left", padx=4)
        ttk.Button(tf, text="解封", width=8, command=self._on_unblock)\
            .pack(side="left", padx=4)
        ttk.Label(tf, text="端口:").pack(side="left", padx=(14, 2))
        self.tport_var = tk.IntVar(value=SSH_TARGET_PORT)
        ttk.Entry(tf, textvariable=self.tport_var, width=7,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Label(tf, text="失败延迟:").pack(side="left", padx=(12, 2))
        self.tdelay_var = tk.DoubleVar(value=0.15)
        ttk.Spinbox(tf, from_=0, to=5, increment=0.05,
                    textvariable=self.tdelay_var, width=6).pack(side="left")
        ttk.Label(tf, text="封禁阈值:").pack(side="left", padx=(12, 2))
        self.tlock_var = tk.IntVar(value=0)
        ttk.Spinbox(tf, from_=0, to=50, textvariable=self.tlock_var,
                    width=6).pack(side="left")
        self.target_var = tk.StringVar(value="未启动")
        ttk.Label(tf, textvariable=self.target_var, font=("Consolas", 9),
                  foreground="#3B6D11").pack(side="left", padx=(14, 0))

        # ---- 目标 ----
        gf = ttk.LabelFrame(self, text="攻击目标")
        gf.grid(row=3, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Label(gf, text="地址:").pack(side="left", padx=(8, 2))
        self.host_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(gf, textvariable=self.host_var, width=16,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Label(gf, text="端口:").pack(side="left", padx=(10, 2))
        self.port_var = tk.IntVar(value=SSH_TARGET_PORT)
        ttk.Entry(gf, textvariable=self.port_var, width=7,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Button(gf, text="探测端口", width=10, command=self._on_probe)\
            .pack(side="left", padx=(14, 4), pady=6)
        ttk.Button(gf, text="用靶场地址", width=11, command=self._use_target)\
            .pack(side="left", padx=4)
        self.banner_var = tk.StringVar(value="")
        ttk.Label(gf, textvariable=self.banner_var, font=("Consolas", 9),
                  foreground="#888780").pack(side="left", padx=(12, 0))

        # ---- 账号与字典 ----
        af = ttk.LabelFrame(self, text="账号与字典")
        af.grid(row=4, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Label(af, text="用户名(逗号分隔):").pack(side="left", padx=(8, 2))
        self.user_var = tk.StringVar(value="admin, root, test, testuser, git")
        ttk.Entry(af, textvariable=self.user_var, width=34,
                  font=("Consolas", 10)).pack(side="left")
        ttk.Button(af, text="常用用户名", width=11,
                   command=lambda: self.user_var.set(", ".join(BUILTIN_USERS)))\
            .pack(side="left", padx=(10, 4), pady=6)

        df = ttk.Frame(af)
        df.pack(side="left", padx=(14, 0))
        ttk.Button(df, text="加载字典文件", width=12,
                   command=self._on_load_dict).pack(side="left", padx=2)
        ttk.Button(df, text="规则变形", width=9,
                   command=self._on_expand).pack(side="left", padx=2)
        ttk.Button(df, text="恢复内置", width=9,
                   command=self._on_reset_dict).pack(side="left", padx=2)
        self.dict_var = tk.StringVar()
        ttk.Label(df, textvariable=self.dict_var, font=("Consolas", 9),
                  foreground="#888780").pack(side="left", padx=(8, 0))
        self._update_dict_label()

        # ---- 参数 + 控制 ----
        pf = ttk.LabelFrame(self, text="并发与频率")
        pf.grid(row=5, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Label(pf, text="线程:").pack(side="left", padx=(8, 2))
        self.thread_var = tk.IntVar(value=6)
        ttk.Spinbox(pf, from_=1, to=32, textvariable=self.thread_var,
                    width=6).pack(side="left", padx=(0, 12))
        ttk.Label(pf, text="请求间隔(秒):").pack(side="left", padx=(0, 2))
        self.delay_var = tk.DoubleVar(value=0.0)
        ttk.Spinbox(pf, from_=0, to=3, increment=0.05,
                    textvariable=self.delay_var, width=6).pack(side="left")
        ttk.Label(pf, text="超时:").pack(side="left", padx=(12, 2))
        self.timeout_var = tk.DoubleVar(value=6.0)
        ttk.Spinbox(pf, from_=2, to=30, increment=1,
                    textvariable=self.timeout_var, width=6).pack(side="left")
        ttk.Button(pf, text="▶ 开始暴破", width=13,
                   command=self._on_start).pack(side="left", padx=(20, 4), pady=6)
        ttk.Button(pf, text="■ 停止", width=9,
                   command=self._on_stop).pack(side="left", padx=4)
        ttk.Button(pf, text="清空结果", width=10,
                   command=self._clear_results).pack(side="left", padx=4)

        # ---- 进度 ----
        self.prog = ttk.Progressbar(self, mode="determinate")
        self.prog.grid(row=6, column=0, columnspan=4, sticky="ew",
                       padx=12, pady=(8, 2))
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(self, textvariable=self.status_var,
                  font=("Microsoft YaHei", 9)).grid(
            row=6, column=4, columnspan=2, sticky="w", padx=6)
        self.stat_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.stat_var, font=("Consolas", 9),
                  foreground="#888780")\
            .grid(row=7, column=0, columnspan=6, sticky="w", padx=12)

        # ---- 表格 + 详情（可拖拽，详情默认占 1/4）----
        self.grid_rowconfigure(8, weight=1)
        self.grid_columnconfigure(5, weight=1)
        self.paned = ttk.PanedWindow(self, orient="vertical")
        self.paned.grid(row=8, column=0, columnspan=6, sticky="nsew",
                        padx=12, pady=6)

        top = ttk.Frame(self.paned)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(top, columns=cols, show="headings", height=10)
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=width,
                             anchor="center" if key in self.FIXED_COLS else "w",
                             stretch=key not in self.FIXED_COLS)
        vsb = ttk.Scrollbar(top, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        hsb = ttk.Scrollbar(top, orient="horizontal", command=self.tree.xview)
        self.tree.configure(xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        top.grid_rowconfigure(0, weight=1)
        top.grid_columnconfigure(0, weight=1)

        self.tree.tag_configure("hit", background="#FFD7D5",
                                foreground="#A32D2D")
        self.tree.tag_configure("warn", foreground="#B26B00")
        self.tree.tag_configure("bad", foreground="#A32D2D")
        self.tree.tag_configure("dim", foreground="#888780")

        self._attach_tooltip(self.tree, self.COLUMNS)
        self._attach_detail(self.tree)

        bottom = ttk.Frame(self.paned)
        ttk.Label(bottom, text="这次尝试的详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold"))\
            .pack(anchor="w", pady=(2, 2))
        bf = ttk.Frame(bottom)
        bf.pack(fill="both", expand=True)
        self.detail = tk.Text(bf, height=6, state="disabled", wrap="word",
                              font=("Consolas", 10))
        self.detail.pack(side="left", fill="both", expand=True)
        ttk.Scrollbar(bf, orient="vertical", command=self.detail.yview)\
            .pack(side="left", fill="y")

        self.paned.add(top, weight=3)
        self.paned.add(bottom, weight=1)
        self._sash_set = False
        self.paned.bind("<Configure>", self._set_initial_sash)

        ttk.Label(self,
                  text="⚠ 只对自有或书面授权的机器使用。《刑法》285 条："
                       "非法侵入计算机信息系统，三年以下有期徒刑或拘役。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=9, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 8))

        self._render_detail(None)

    def _set_initial_sash(self, event=None):
        if getattr(self, "_sash_set", False):
            return
        h = self.paned.winfo_height()
        if h > 100:
            self.paned.sashpos(0, int(h * 0.75))
            self._sash_set = True

    # ---- 靶场 ----
    def _on_target_start(self):
        if self.target:
            self.status_var.set("靶场已经在运行")
            return
        try:
            self.target = SshTarget(
                port=self.tport_var.get(),
                fail_delay=self.tdelay_var.get(),
                lock_after=self.tlock_var.get(),
            )
            self.target.start()
        except Exception as e:
            messagebox.showerror("启动失败", str(e))
            self.target = None
            return
        acc = ", ".join(f"{u}/{p}" for u, p in list(DEFAULT_ACCOUNTS.items())[:3])
        self.target_var.set(f"已启动 :{self.tport_var.get()}")
        self.status_var.set(f"靶场已启动，内置账号 {acc} ...")
        self._use_target()

    def _on_target_stop(self):
        if not self.target:
            return
        self.target.stop()
        self.target = None
        self.target_var.set("未启动")
        self.status_var.set("靶场已停止")

    def _on_unblock(self):
        if not self.target:
            self.status_var.set("先启动靶场")
            return
        self.target.unblock("127.0.0.1")
        self.status_var.set("已解封（失败计数清零）")

    def _use_target(self):
        self.host_var.set("127.0.0.1")
        self.port_var.set(self.tport_var.get())
        self.status_var.set(f"目标已设为本地靶场 127.0.0.1:{self.tport_var.get()}")

    # ---- 目标探测 ----
    def _on_probe(self):
        host = self.host_var.get().strip()
        port = self.port_var.get()
        self.status_var.set("正在探测…")

        def run():
            r = probe(host, port, timeout=4)
            self.q.put(("probe", r, None))
            self.q.put(("idle", None, None))

        self.busy = True
        threading.Thread(target=run, daemon=True).start()
        self.after(60, self._poll)

    # ---- 字典 ----
    def _update_dict_label(self):
        self.dict_var.set(f"当前字典 {len(self.passwords)} 条")

    def _on_load_dict(self):
        path = filedialog.askopenfilename(
            title="选择密码字典", filetypes=[("文本文件", "*.txt"),
                                             ("所有文件", "*.*")])
        if not path:
            return
        try:
            words = load_ssh_wordlist(path, limit=200000)
        except Exception as e:
            messagebox.showerror("读取失败", str(e))
            return
        if not words:
            messagebox.showwarning("空字典", "这个文件里没有读到有效内容")
            return
        self.passwords = words
        self._update_dict_label()
        self.status_var.set(f"已加载 {len(words)} 条：{os.path.basename(path)}")

    def _on_expand(self):
        n0 = len(self.passwords)
        self.passwords = expand_with_suffixes(self.passwords)
        self._update_dict_label()
        self.status_var.set(f"规则变形：{n0} → {len(self.passwords)} 条")

    def _on_reset_dict(self):
        self.passwords = list(BUILTIN_PASSWORDS)
        self._update_dict_label()
        self.status_var.set("已恢复内置弱密码字典")

    # ---- 暴破 ----
    def _on_start(self):
        if self.busy:
            return
        users = [u.strip() for u in self.user_var.get().replace("\n", ",").split(",")
                 if u.strip()]
        if not users:
            messagebox.showwarning("缺用户名", "至少填一个用户名")
            return
        if not self.passwords:
            messagebox.showwarning("空字典", "密码字典是空的")
            return

        host = self.host_var.get().strip()
        port = self.port_var.get()
        est = ssh_estimate(len(users), len(self.passwords),
                           delay=self.delay_var.get(),
                           workers=self.thread_var.get())
        if est["seconds"] > 120:
            if not messagebox.askyesno(
                    "确认",
                    f"预计需要 {est['text']}（{est['requests']} 次请求）。\n"
                    f"继续吗？\n\n提示：调大「请求间隔」会更慢但更不容易被封。") :
                return

        # 铁律：tkinter 变量只能在主线程读。放进后台线程 get() 会抛
        # "main thread is not in main loop"。所以先把值取出来再传给线程。
        workers = self.thread_var.get()
        delay = self.delay_var.get()
        timeout = self.timeout_var.get()
        passwords = list(self.passwords)
        stop_event = self.stop_event

        self.stop_event.clear()
        self.busy = True
        self.started_at = time.time()
        self.prog["value"] = 0
        self.status_var.set("暴破中…")

        def run():
            try:
                res = ssh_brute(
                    host, port=port, usernames=users, passwords=passwords,
                    workers=workers, delay=delay,
                    timeout=timeout, stop_event=stop_event,
                    progress_cb=lambda d, t, m: self.q.put(("prog", (d, t, m), None)),
                    result_cb=lambda r: self.q.put(("try", r, None)),
                )
                self.q.put(("done", res, None))
            except Exception as e:
                self.q.put(("error", f"{type(e).__name__}: {e}", None))
            finally:
                self.q.put(("idle", None, None))

        threading.Thread(target=run, daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止…")

    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "idle":
                    self.busy = False
                elif kind == "probe":
                    if x["open"]:
                        self.banner_var.set(x.get("banner", "")[:44])
                        self.status_var.set("端口开放")
                    else:
                        self.banner_var.set("")
                        self.status_var.set(x.get("msg", "端口未开放"))
                elif kind == "prog":
                    d, t, m = x
                    if t:
                        self.prog["value"] = d * 100 / t
                    self.status_var.set(m[:60])
                elif kind == "try":
                    self._add(x)
                elif kind == "error":
                    self.status_var.set(f"× {x}")
                elif kind == "done":
                    self._on_done(x)
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _add(self, r):
        key = f"{r['username']}\x00{r['password']}"
        vals = (r["username"], r["password"],
                self.STATUS_TEXT.get(r["status"], r["status"]),
                f"{r['elapsed']*1000:.0f} ms", r["msg"][:60])
        iid, is_new = self._put_row(self.rows, key, vals, r)
        self.tree.item(iid, tags=(self.STATUS_TAG.get(r["status"], ""),))
        if r["status"] == ST_SUCCESS:
            self.hits.append(r)
            self.tree.see(iid)          # 命中的行滚到可见处

    def _on_done(self, res):
        el = res["elapsed"]
        rate = res["requests"] / el if el > 0 else 0
        self.stat_var.set(
            f"请求 {res['requests']}/{res['total']} 次 · 命中 {len(res['found'])} 个 · "
            f"耗时 {el:.1f}s · {rate:.1f} 次/秒")
        if res["found"]:
            txt = "  ".join(f"{h['username']}:{h['password']}"
                            for h in res["found"])
            self.status_var.set(f"✓ 命中 {len(res['found'])} 个 → {txt}")
            messagebox.showinfo(
                "暴破成功",
                "拿到以下账号（说明这些密码在字典里 = 弱密码）：\n\n" +
                "\n".join(f"  {h['username']}  /  {h['password']}"
                          for h in res["found"]) +
                "\n\n防御办法：禁用密码登录改用密钥、开 MFA、上 fail2ban。")
        elif res["blocked"]:
            self.status_var.set("⛔ 检测到封禁（fail2ban 生效），已停止")
        elif res["stopped"]:
            self.status_var.set("已手动停止")
        else:
            self.status_var.set("× 字典跑完，没有命中（说明密码不在字典里）")

    def _render_detail(self, r):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if not r:
            self.detail.insert("end", "请在上方表格中选择一次尝试查看详情。")
        else:
            self.detail.insert("end", f"用户名    : {r['username']}\n")
            self.detail.insert("end", f"尝试密码  : {r['password']}\n")
            self.detail.insert("end",
                               f"结果      : {self.STATUS_TEXT.get(r['status'], r['status'])}\n")
            self.detail.insert("end", f"耗时      : {r['elapsed']*1000:.0f} ms\n")
            self.detail.insert("end", f"服务端回应: {r['msg']}\n")
            self.detail.insert("end", "\n" + self._explain(r))
        self.detail.configure(state="disabled")

    @staticmethod
    def _explain(r):
        st = r["status"]
        if st == ST_SUCCESS:
            return ("【命中】这个密码在字典里，说明它是弱密码。\n"
                    "攻击者拿到后可以做任何该账号权限内的事。")
        if st == ST_FAILED:
            return ("【密码错误】服务器明确回复了 FAILURE。\n"
                    "这是有效失败 —— 说明用户名的存在性、网络、协议都正常，\n"
                    "只是这一个密码不对。注意：失败通常比成功慢，\n"
                    "因为服务端会故意延迟（防暴破）。")
        if st == ST_BLOCKED:
            return ("【疑似封禁】握手阶段连接就被中断，而不是返回密码错误。\n"
                    "这是 fail2ban / 频率限制生效的典型表现：\n"
                    "对方已经把你拉黑，继续试全是无效请求，\n"
                    "而且会坐实攻击行为。程序已自动停手。")
        return ("【连接错误】网络不通、端口未开放、超时，\n"
                "或服务端根本不接受密码认证（只允许密钥）。\n"
                "后者对攻击者是死路，对防守方则是最有效的防御。")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.hits.clear()
        self.prog["value"] = 0
        self.stat_var.set("")
        self.status_var.set("已清空结果")
        self._render_detail(None)


# ============================================================
# 功能 13a：目录 / 敏感文件扫描（Web 路径爆破）
#
# 和功能 12 子域名爆破是同一套思路，换个靶面再来一次：
#     泛解析  -> 随机子域名试探，解析出 IP 的就是假货
#     软 404  -> 随机路径试探，长度内容一样的就是假货
# 页面层继续套项目的模板：后台线程 + 队列 + after 轮询、
# 选中行联动详情、表格悬停提示、PanedWindow 可拖拽分隔。
# ============================================================
class DirScanPage(ttk.Frame, _TreeTooltipMixin, _DetailSelectMixin):
    """功能 13a：字典爆破 Web 路径，把网站「忘了删」的东西找出来"""

    REPORT_SECTION = "目录/敏感文件扫描"

    def report_rows(self):
        """结果在算法层已经分好级了，直接搬过来。"""
        rows = []
        for r in self.results:
            rows.append({
                "目标": dir_normalize_base(self.base_var.get()) or "—",
                "发现": r["path"], "等级": r["level"],
                "说明": "；".join(r["reasons"]),
            })
        return rows

    COLUMNS = [("path", "路径", 190, False), ("status", "状态码", 70, False),
               ("size", "大小", 78, False), ("level", "等级", 62, False),
               ("why", "判据", 225, True), ("risk", "风险说明", 290, True)]

    def __init__(self, master):
        super().__init__(master)
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.busy = False
        self.rows = {}                  # 路径 -> 行 id（覆盖刷新）
        self.results = []               # 完整结果（导出 CSV 用）
        self.words = list(DEFAULT_PATHS)
        self.server = None              # 本地靶场（启动后才有）
        self.baseline = None
        self._build()

    def _build(self):
        ttk.Label(self, text="目录 / 敏感文件扫描",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=6, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="拿字典挨个敲门，把网站目录里「忘了删」的东西找出来："
                       ".git/、.env、数据库备份、源码打包、后台入口。"
                       "和功能 12 子域名爆破是同一套思路 —— 换个靶面再来一次。",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))

        # ---- 靶场 ----
        tf = ttk.LabelFrame(self, text="本地靶场（推荐：一键启动，只监听 127.0.0.1）")
        tf.grid(row=2, column=0, columnspan=6, sticky="ew", padx=12, pady=4)
        ttk.Button(tf, text="启动靶场", width=11, command=self._on_target_start)\
            .pack(side="left", padx=(8, 4), pady=6)
        ttk.Button(tf, text="停止靶场", width=11, command=self._on_target_stop)\
            .pack(side="left", padx=4, pady=6)
        ttk.Button(tf, text="用靶场地址", width=11, command=self._use_target)\
            .pack(side="left", padx=4, pady=6)
        self.target_var = tk.StringVar(value="未启动")
        ttk.Label(tf, textvariable=self.target_var, font=("Microsoft YaHei", 9),
                  foreground="#888780").pack(side="left", padx=(12, 8))

        # ---- 参数行（Frame + pack，全屏时不会被列拉伸拆散）----
        pf = ttk.Frame(self)
        pf.grid(row=3, column=0, columnspan=6, sticky="w", padx=12, pady=4)
        ttk.Label(pf, text="目标站点:").pack(side="left")
        self.base_var = tk.StringVar(value=f"http://127.0.0.1:{WEB_TARGET_PORT}")
        ttk.Entry(pf, textvariable=self.base_var, width=28,
                  font=("Consolas", 11)).pack(side="left", padx=(4, 18))
        ttk.Label(pf, text="线程:").pack(side="left")
        self.thread_var = tk.IntVar(value=20)
        ttk.Spinbox(pf, from_=1, to=100, textvariable=self.thread_var,
                    width=6).pack(side="left", padx=(4, 18))
        ttk.Label(pf, text="超时(秒):").pack(side="left")
        self.timeout_var = tk.DoubleVar(value=5.0)
        ttk.Spinbox(pf, from_=1, to=20, increment=0.5,
                    textvariable=self.timeout_var, width=6)\
            .pack(side="left", padx=(4, 18))
        ttk.Label(pf, text="限速(次/秒):").pack(side="left")
        self.qps_var = tk.IntVar(value=0)
        ttk.Spinbox(pf, from_=0, to=50, textvariable=self.qps_var,
                    width=6).pack(side="left", padx=4)

        # ---- 两个教学开关 ----
        self.nocheck_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self,
                        text="跳过软404检测（勾上再扫一次，看看假货能有多离谱）",
                        variable=self.nocheck_var)\
            .grid(row=4, column=0, columnspan=6, sticky="w", padx=12, pady=2)
        self.soft_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(self,
                        text="靶场用软404模式（不存在的路径也返回 200）",
                        variable=self.soft_var, command=self._on_toggle_soft)\
            .grid(row=5, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 4))

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=6, column=0, columnspan=6, sticky="w", padx=12, pady=8)
        ttk.Button(bf, text="开始扫描", width=12, command=self._on_start)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="停止", width=8, command=self._on_stop)\
            .grid(row=0, column=1, padx=3)
        ttk.Button(bf, text="清空结果", width=10, command=self._clear_results)\
            .grid(row=0, column=2, padx=(16, 3))
        ttk.Button(bf, text="导出CSV", width=10, command=self._on_export)\
            .grid(row=0, column=3, padx=3)
        ttk.Button(bf, text="加载字典", width=10, command=self._on_load_dict)\
            .grid(row=0, column=4, padx=(16, 3))
        ttk.Button(bf, text="恢复内置字典", width=14, command=self._on_reset_dict)\
            .grid(row=0, column=5, padx=3)

        self.dict_var = tk.StringVar()
        ttk.Label(self, textvariable=self.dict_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=7, column=0, columnspan=6, sticky="w", padx=12)
        self._refresh_dict_label()

        self.prog = ttk.Progressbar(self, mode="determinate", length=620)
        self.prog.grid(row=8, column=0, columnspan=6, sticky="w", padx=12, pady=(8, 0))
        self.status_var = tk.StringVar(value="就绪 · 先点「启动靶场」，再点「开始扫描」")
        ttk.Label(self, textvariable=self.status_var, font=("Microsoft YaHei", 9),
                  foreground="#888780")\
            .grid(row=9, column=0, columnspan=6, sticky="w", padx=12, pady=(2, 2))

        self.base_label_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.base_label_var, font=("Consolas", 9),
                  foreground="#888780")\
            .grid(row=10, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 6))

        # ---- 表格 + 详情（PanedWindow：中间的分隔条可以用鼠标上下拖）----
        self.grid_rowconfigure(11, weight=1)
        self.grid_columnconfigure(0, weight=1)
        pane = ttk.PanedWindow(self, orient="vertical")
        pane.grid(row=11, column=0, columnspan=6, sticky="nsew", padx=12, pady=4)

        top = ttk.Frame(pane)
        cols = [c[0] for c in self.COLUMNS]
        self.tree = ttk.Treeview(top, columns=cols, show="headings", height=10)
        for key, title, width, stretch in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=60, anchor="w",
                             stretch=stretch)
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(top, orient="vertical", command=self.tree.yview)
        sb.pack(side="left", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        hsb = ttk.Scrollbar(top, orient="horizontal", command=self.tree.xview)
        hsb.pack(side="bottom", fill="x")
        self.tree.configure(xscrollcommand=hsb.set)

        bottom = ttk.Frame(pane)
        ttk.Label(bottom, text="响应详情（选中上方表格中的一行）",
                  font=("Microsoft YaHei", 10, "bold")).pack(anchor="w")
        self.detail = tk.Text(bottom, height=8, width=88, state="disabled",
                              font=("Consolas", 10), wrap="word")
        self.detail.pack(side="left", fill="both", expand=True)
        dsb = ttk.Scrollbar(bottom, orient="vertical", command=self.detail.yview)
        dsb.pack(side="left", fill="y")
        self.detail.configure(yscrollcommand=dsb.set)

        pane.add(top, weight=3)
        pane.add(bottom, weight=1)
        self.pane = pane
        # 页面第一次显示时把 sash 放到 75% 处，让详情区初始占 1/4
        self._sash_set = False
        pane.bind("<Configure>", self._set_initial_sash)

        self._attach_tooltip(self.tree, self.COLUMNS)
        self._attach_detail(self.tree)
        self._render_detail(None)

        ttk.Label(self,
                  text="⚠ 只对自有站点或已书面授权的目标使用；"
                       "默认靶场是本机 127.0.0.1:8900。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=12, column=0, columnspan=6, sticky="w", padx=12, pady=(4, 8))

    def _set_initial_sash(self, event=None):
        """只在第一次布局完成时设一次，之后用户拖到哪就是哪（不覆盖）。"""
        if getattr(self, "_sash_set", False):
            return
        h = self.pane.winfo_height()
        if h > 20:
            self.pane.sashpos(0, int(h * 0.75))
            self._sash_set = True

    # ---- 字典 ----
    def _refresh_dict_label(self):
        self.dict_var.set(f"当前字典：{len(self.words)} 条路径"
                          f"（后台 / 源码仓库 / 配置 / 备份 / 日志 / 探针 / 接口）")

    def _on_load_dict(self):
        path = filedialog.askopenfilename(
            title="选择路径字典",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            words = load_dir_wordlist(path)
        except Exception as e:
            messagebox.showerror("读取失败", f"无法读取字典文件：\n{e}")
            return
        if not words:
            messagebox.showwarning("字典为空", "这个文件里没有可用的条目。")
            return
        self.words = words
        self._refresh_dict_label()
        self.status_var.set(f"已加载外部字典：{len(words)} 条")

    def _on_reset_dict(self):
        self.words = list(DEFAULT_PATHS)
        self._refresh_dict_label()
        self.status_var.set("已恢复内置字典")

    # ---- 靶场 ----
    def _use_target(self):
        self.base_var.set(f"http://127.0.0.1:{WEB_TARGET_PORT}")

    def _on_toggle_soft(self):
        set_soft404(self.soft_var.get())
        mode = ("软404（不存在的路径也返回 200，只能靠长度+内容识破）"
                if self.soft_var.get() else "硬404（老实返回 404）")
        self.status_var.set(f"靶场已切换为 {mode}，重新扫描一次对比结果")

    def _on_target_start(self):
        if self.server is not None:
            self.status_var.set("靶场已经在运行了")
            return
        try:
            self.server = start_web_target(WEB_TARGET_PORT)
        except OSError as e:
            messagebox.showerror("启动失败",
                                 f"端口 {WEB_TARGET_PORT} 起不来：\n{e}")
            return
        url = f"http://127.0.0.1:{WEB_TARGET_PORT}"
        self.target_var.set(f"运行中：{url}（也可以在浏览器里打开看）")
        self.base_var.set(url)
        self.status_var.set(
            f"靶场已启动：{url} · 里面埋了 .env / .git / 数据库备份，去扫吧")

    def _on_target_stop(self):
        if self.server is None:
            self.status_var.set("靶场没在运行")
            return
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass
        self.server = None
        self.target_var.set("未启动")
        self.status_var.set("靶场已停止")

    # ---- 事件（主线程）----
    def _on_start(self):
        if self.busy:
            return
        base = dir_normalize_base(self.base_var.get())
        if not base:
            messagebox.showwarning("输入为空",
                                   "请填写目标站点，例如 127.0.0.1:8900")
            return
        if not self.words:
            messagebox.showwarning("字典为空", "请先加载或恢复字典。")
            return
        # 铁律：tkinter 变量的 .get() 只能在主线程调，开线程前全部取好
        args = (base, list(self.words), self.thread_var.get(),
                self.timeout_var.get(), self.qps_var.get(),
                not self.nocheck_var.get())
        self.busy = True
        self.stop_event.clear()
        self.prog["value"] = 0
        self.results = []
        self.status_var.set(f"正在摸底 {base} ...（先搞清楚「不存在」长什么样）")
        threading.Thread(target=self._worker, args=args, daemon=True).start()
        self.after(60, self._poll)

    def _on_stop(self):
        if self.busy:
            self.stop_event.set()
            self.status_var.set("正在停止 ...")

    def _clear_results(self):
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.rows.clear()
        self._clear_row_data()
        self.results = []
        self.prog["value"] = 0
        self.status_var.set("已清空结果")
        self._render_detail(None)

    def _on_export(self):
        if not self.results:
            messagebox.showinfo("没有数据", "先扫描出结果再导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出扫描结果", defaultextension=".csv",
            filetypes=[("CSV 文件", "*.csv"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            save_dir_csv(self.results, path)
        except Exception as e:
            messagebox.showerror("导出失败", str(e))
            return
        self.status_var.set(f"已导出 {len(self.results)} 条到 {path}")

    # ---- 后台线程 ----
    def _worker(self, base, words, threads, timeout, qps, check):
        try:
            if check:
                bl = probe_baseline(base, timeout=timeout)
                if not bl["ok"]:
                    self.q.put(("error", bl["error"], None))
                    return
            else:
                bl = {"ok": True, "soft404": False, "notfound_status": None,
                      "lengths": [], "samples": [], "home": None}
            self.q.put(("base", bl, None))
            dir_scan(base, words=words, max_workers=threads, timeout=timeout,
                     qps=qps, baseline=bl, stop_event=self.stop_event,
                     result_cb=lambda r: self.q.put(("res", r, None)),
                     progress_cb=lambda d, t: self.q.put(("prog", (d, t), None)))
            self.q.put(("done", None, None))
        except Exception as ex:
            self.q.put(("error", str(ex), None))

    # ---- 主线程轮询 ----
    def _poll(self):
        try:
            while True:
                kind, x, _ = self.q.get_nowait()
                if kind == "prog":
                    d, t = x
                    self.prog["value"] = (d / t * 100) if t else 0
                    self.status_var.set(
                        f"扫描中 ... {d}/{t}（已命中 {len(self.rows)} 条）")
                elif kind == "base":
                    self._show_baseline(x)
                elif kind == "res":
                    self._add(x)
                elif kind == "done":
                    self.busy = False
                    self.prog["value"] = 100
                    hi = sum(1 for r in self.results if r["level"] == "高危")
                    self.status_var.set(
                        f"完成 · 命中 {len(self.rows)} 条，其中高危 {hi} 条 · "
                        f"{datetime.now():%H:%M:%S}")
                    return
                elif kind == "error":
                    self.busy = False
                    self.status_var.set(f"出错：{x}")
                    return
        except queue.Empty:
            pass
        if self.busy:
            self.after(60, self._poll)

    def _show_baseline(self, bl):
        self.baseline = bl
        home = bl.get("home") or {}
        fp = " / ".join(x for x in (home.get("server", ""),
                                    home.get("powered", "")) if x)
        if bl.get("soft404"):
            s = (f"摸底结果：这个站是【软404】—— 不存在的路径也返回 200，"
                 f"「不存在」页长度 {bl['lengths']} 字节，"
                 f"只能靠长度+内容把它滤掉")
        elif bl.get("notfound_status"):
            s = f"摸底结果：这个站老实返回 HTTP {bl['notfound_status']}，不存在的好认"
        else:
            s = "摸底结果：没探到「不存在」的特征，判定会比较保守"
        if fp:
            s += f" · 服务器指纹：{fp}"
        self.base_label_var.set(s)

    def _add(self, r):
        self.results.append(r)
        vals = (r["path"], r["status"], r["length"], r["level"],
                r["why"], "；".join(r["reasons"][:2]))
        self._put_row(self.rows, r["path"], vals, r)

    def _render_detail(self, r):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if r is None:
            self.detail.insert("end", "请在上方表格中选择一条路径查看响应详情。\n")
            self.detail.insert("end", "提示：选中 .env 能看到靶场里明文写的数据库密码。")
        else:
            self.detail.insert("end", f"路径      : {r['path']}\n")
            self.detail.insert("end", f"完整 URL  : {r['url']}\n")
            self.detail.insert("end", f"状态码    : {r['status']}\n")
            self.detail.insert("end", f"响应大小  : {r['length']} 字节\n")
            if r.get("location"):
                self.detail.insert("end", f"重定向到  : {r['location']}\n")
            fp = " / ".join(x for x in (r.get("server", ""),
                                        r.get("powered", "")) if x)
            if fp:
                self.detail.insert("end", f"服务器    : {fp}\n")
            self.detail.insert("end", f"判据      : {r['why']}\n")
            self.detail.insert("end", f"风险等级  : {r['level']}\n")
            self.detail.insert("end", "风险说明  :\n")
            for s in r["reasons"]:
                self.detail.insert("end", f"    · {s}\n")
            body = (r.get("body") or "").strip()
            if body:
                self.detail.insert("end",
                                   "\n响应内容预览（这就是攻击者能拿到的东西）:\n")
                self.detail.insert("end", "-" * 62 + "\n")
                self.detail.insert("end", body[:900])
                if len(body) > 900:
                    self.detail.insert("end", "\n... （已截断）")
        self.detail.configure(state="disabled")


# ============================================================
# 功能 13b：渗透测试报告生成器（菜单 14）
#
# 前面 12 个功能是零件，这个是把它们装成整机：
# 各页面只要声明 REPORT_SECTION + report_rows()，主窗口创建页面时
# 会自动登记到这里（见 main.py 的 _show），本页只负责勾选 + 渲染。
# ============================================================
class ReportPage(ttk.Frame):
    """功能 14：把各功能的扫描结果汇总成一份 HTML 渗透报告"""

    def __init__(self, master):
        super().__init__(master)
        self.vars = {}          # 功能名 -> BooleanVar
        self.last_path = ""
        self._build()

    def _build(self):
        ttk.Label(self, text="渗透测试报告生成",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, columnspan=4, sticky="w", padx=12, pady=(12, 2))
        ttk.Label(self,
                  text="把各功能扫出来的发现汇总成一份 HTML 报告：概览数字、风险汇总、分节明细。"
                       "页面是第一次点菜单才创建的，所以「没打开过的功能」不会出现在这里 —— 先去跑一遍再来。",
                  font=("Microsoft YaHei", 9), foreground="#888780",
                  wraplength=820, justify="left")\
            .grid(row=1, column=0, columnspan=4, sticky="w", padx=12, pady=(0, 8))

        # ---- 工具栏 ----
        tb = ttk.Frame(self)
        tb.grid(row=2, column=0, columnspan=4, sticky="w", padx=12, pady=(4, 4))
        ttk.Button(tb, text="刷新", width=8, command=self._refresh)\
            .pack(side="left", padx=3)
        ttk.Button(tb, text="全选", width=8,
                   command=lambda: self._select_all(True)).pack(side="left", padx=3)
        ttk.Button(tb, text="全不选", width=8,
                   command=lambda: self._select_all(False)).pack(side="left", padx=3)

        # ---- 可选功能列表 ----
        self.grid_rowconfigure(3, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.list_frame = ttk.LabelFrame(self, text="可选功能")
        self.list_frame.grid(row=3, column=0, columnspan=4, sticky="nsew",
                             padx=12, pady=4)

        # ---- 报告信息 ----
        inf = ttk.Frame(self)
        inf.grid(row=4, column=0, columnspan=4, sticky="w", padx=12, pady=8)
        ttk.Label(inf, text="目标:").pack(side="left")
        self.target_var = tk.StringVar(value="127.0.0.1 本地靶场")
        ttk.Entry(inf, textvariable=self.target_var, width=30)\
            .pack(side="left", padx=(4, 18))
        ttk.Label(inf, text="报告标题:").pack(side="left")
        self.title_var = tk.StringVar(value="渗透测试报告")
        ttk.Entry(inf, textvariable=self.title_var, width=20)\
            .pack(side="left", padx=(4, 18))
        ttk.Label(inf, text="备注:").pack(side="left")
        self.note_var = tk.StringVar()
        ttk.Entry(inf, textvariable=self.note_var, width=28)\
            .pack(side="left", padx=4)

        # ---- 按钮 ----
        bf = ttk.Frame(self)
        bf.grid(row=5, column=0, columnspan=4, sticky="w", padx=12, pady=4)
        ttk.Button(bf, text="生成报告", width=14, command=self._on_generate)\
            .grid(row=0, column=0, padx=3)
        ttk.Button(bf, text="打开上次报告", width=14, command=self._on_open)\
            .grid(row=0, column=1, padx=3)
        self.open_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bf, text="生成后自动用浏览器打开",
                        variable=self.open_var).grid(row=0, column=2, padx=(14, 3))

        self.status_var = tk.StringVar(value="")
        ttk.Label(self, textvariable=self.status_var,
                  font=("Microsoft YaHei", 9), foreground="#888780",
                  wraplength=820, justify="left")\
            .grid(row=6, column=0, columnspan=4, sticky="w", padx=12, pady=(8, 0))

        ttk.Label(self,
                  text="⚠ 报告仅供自有资产自查与教学演示；"
                       "所有目标均为本机靶场或已书面授权的环境。",
                  font=("Microsoft YaHei", 9), foreground="#A32D2D")\
            .grid(row=7, column=0, columnspan=4, sticky="w", padx=12, pady=(10, 8))

        self._refresh()

    # ---- 列表 ----
    def _refresh(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        self.vars.clear()

        items = collect()
        if not items:
            ttk.Label(self.list_frame,
                      text="还没有任何功能登记进来。先在左侧打开几个功能、跑一遍扫描，"
                           "再回到这一页点「刷新」。",
                      font=("Microsoft YaHei", 10), foreground="#888780")\
                .pack(anchor="w", padx=14, pady=14)
            self.status_var.set("")
            return

        for name, rows, err in items:
            var = tk.BooleanVar(value=bool(rows))
            self.vars[name] = var
            f = ttk.Frame(self.list_frame)
            f.pack(fill="x", padx=10, pady=2)
            ttk.Checkbutton(f, variable=var).pack(side="left")
            ttk.Label(f, text=name, width=22, anchor="w",
                      font=("Microsoft YaHei", 10)).pack(side="left")
            if err:
                ttk.Label(f, text=f"读取失败：{err}", foreground="#A32D2D",
                          font=("Microsoft YaHei", 9)).pack(side="left")
            elif rows:
                hi = sum(1 for r in rows if r.get("等级") == "高危")
                txt = f"{len(rows)} 条"
                if hi:
                    txt += f"（高危 {hi}）"
                ttk.Label(f, text=txt, foreground="#3B6D11",
                          font=("Microsoft YaHei", 9)).pack(side="left", padx=(8, 0))
            else:
                ttk.Label(f, text="暂无数据", foreground="#888780",
                          font=("Microsoft YaHei", 9)).pack(side="left", padx=(8, 0))

        total = sum(len(r) for _, r, _ in items)
        self.status_var.set(f"已登记 {len(items)} 个功能，共 {total} 条发现。"
                            f"勾选要包含进报告的功能，然后点「生成报告」。")

    def _select_all(self, val):
        for v in self.vars.values():
            v.set(val)

    # ---- 生成 ----
    def _on_generate(self):
        picked = [n for n, v in self.vars.items() if v.get()]
        if not picked:
            messagebox.showwarning("没有勾选功能", "至少勾选一个功能。")
            return
        data = collect(picked)
        if sum(len(r) for _, r, _ in data) == 0:
            if not messagebox.askyesno(
                    "没有数据",
                    "勾选的功能里都没有数据，生成的报告会是空的。继续吗？"):
                return

        text = render_html(data,
                           title=self.title_var.get().strip() or "渗透测试报告",
                           author=self.target_var.get().strip(),
                           note=self.note_var.get().strip())
        default = f"渗透测试报告_{datetime.now():%Y%m%d_%H%M%S}.html"
        path = filedialog.asksaveasfilename(
            title="保存报告", defaultextension=".html", initialfile=default,
            filetypes=[("HTML 文件", "*.html"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            save_html(text, path)
        except Exception as e:
            messagebox.showerror("保存失败", str(e))
            return
        self.last_path = path
        self.status_var.set(f"已生成：{path}")
        if self.open_var.get():
            webbrowser.open(path)

    def _on_open(self):
        if not self.last_path or not os.path.exists(self.last_path):
            messagebox.showinfo("没有报告", "这一轮还没生成过报告。")
            return
        webbrowser.open(self.last_path)


# 首页：渗透测试流水线导览
# ============================================================
class HomePage(ttk.Frame):
    """
    打开工具箱的第一屏。

    三件事：① 一眼看清 14 个功能按什么流程组织 ② 点功能名直接跳过去
    ③ 显示本次会话已经跑过哪些功能（提示可以去生成报告了）

    它不注册进报告生成器（没有 REPORT_SECTION），纯导航用。
    """

    def __init__(self, master, menu, on_goto, get_pages):
        super().__init__(master)
        self.menu = menu
        self.on_goto = on_goto
        self.get_pages = get_pages          # 回调：拿到主窗口已创建的页面字典

        # 编号 → (名称, 说明)，方便跳页和显示进度
        self.index = {}
        for _, items in menu:
            for num, name, desc in items:
                self.index[num] = (name, desc)

        self._build()

    def _build(self):
        pad = {"padx": 16, "pady": 4}
        self.grid_columnconfigure(1, weight=1)

        # ---- 抬头 ----
        ttk.Label(self, text="Python 综合安全工具箱 · 导览",
                  font=("Microsoft YaHei", 18, "bold"))\
            .grid(row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(20, 2))
        ttk.Label(self, text="14 个功能 · 按渗透测试流程分组 · 自带 3 个本地靶场",
                  font=("Microsoft YaHei", 10), foreground="#6b7280")\
            .grid(row=1, column=0, columnspan=2, sticky="w", padx=16, pady=(0, 10))
        ttk.Label(self,
                  text="⚠ 仅供安全学习与授权测试：攻击类功能请只用于下方靶场或你自己的设备。",
                  foreground="#c0392b", font=("Microsoft YaHei", 10),
                  wraplength=660, justify="left")\
            .grid(row=2, column=0, columnspan=2, sticky="w", padx=16, pady=(0, 14))

        # ---- 流水线：一步一行，行间画箭头 ----
        row = 3
        # 「工具」不属于主流程，放到最后，标成辅助
        seq = [(g, it) for g, it in self.menu if g != "工具"] + \
              [(g, it) for g, it in self.menu if g == "工具"]

        for gi, (group, items) in enumerate(seq):
            label = group if group != "工具" else "工具（辅助）"
            ttk.Label(self, text=label, font=("Microsoft YaHei", 11, "bold"),
                      width=18, anchor="w")\
                .grid(row=row, column=0, sticky="w", padx=(16, 4), pady=(5, 2))

            bf = ttk.Frame(self)
            bf.grid(row=row, column=1, sticky="w", pady=(5, 2))
            for i, (num, name, desc) in enumerate(items):
                ttk.Button(bf, text=name, width=17,
                           command=lambda n=num, nm=name, d=desc: self.on_goto(n, nm, d))\
                    .grid(row=0, column=i, padx=3)
            row += 1

            if gi < len(seq) - 1:      # 最后一行不画箭头
                ttk.Label(self, text="↓", foreground="#b0b4ba",
                          font=("Microsoft YaHei", 10))\
                    .grid(row=row, column=0, sticky="w", padx=(16, 4))
                row += 1

        # ---- 本次会话进度 ----
        ttk.Separator(self, orient="horizontal")\
            .grid(row=row, column=0, columnspan=2, sticky="ew", padx=16, pady=(20, 10))
        row += 1

        ttk.Label(self, text="本次会话", font=("Microsoft YaHei", 11, "bold"))\
            .grid(row=row, column=0, sticky="nw", padx=16, pady=(0, 2))

        right = ttk.Frame(self)
        right.grid(row=row, column=1, sticky="w")
        self.progress_var = tk.StringVar(value="还没用过任何功能")
        ttk.Label(right, textvariable=self.progress_var, wraplength=520,
                  justify="left", font=("Microsoft YaHei", 10))\
            .grid(row=0, column=0, sticky="w")

        # 有数据才值得跳去生成报告；没有就禁用，避免点过去是空的
        self.report_btn = ttk.Button(right, text="去生成渗透报告 →",
                                     command=self._goto_report)
        self.report_btn.grid(row=1, column=0, sticky="w", pady=(8, 0))
        row += 1

        # ---- 靶场提示 ----
        ttk.Label(self,
                  text="自带靶场：8899（SQL 注入 · 功能 8/9）、8900（Web 目录 · 功能 13）、"
                       "2222（SSH · 功能 11）—— 在对应页面点「启动靶场」就能用，不用装虚拟机。",
                  foreground="#6b7280", wraplength=660, justify="left",
                  font=("Microsoft YaHei", 9))\
            .grid(row=row, column=0, columnspan=2, sticky="w", padx=16, pady=(18, 0))

    def _goto_report(self):
        """跳到功能 14（报告生成）。"""
        info = self.index.get("14")
        if info:
            self.on_goto("14", info[0], info[1])

    def refresh(self):
        """每次显示首页时刷新：告诉用户已经跑过哪些功能了。"""
        pages = self.get_pages() or {}
        used = [n for n in pages if n in self.index]
        used.sort(key=lambda x: int(x))

        if not used:
            self.progress_var.set(
                "还没用过任何功能。建议从「目录/敏感文件扫描」或「布尔盲注」开始 —— "
                "它们自带靶场，点一下就能跑通。")
            self.report_btn.state(["disabled"])
        else:
            names = "、".join(self.index[n][0] for n in used)
            self.progress_var.set(
                f"已用过 {len(used)} 个功能：{names}\n"
                f"切换页面不会丢结果；去「渗透报告生成」可以把这些结果汇总成一份 HTML 报告。")
            self.report_btn.state(["!disabled"])


# 占位页：尚未实现的功能
# ============================================================
class PlaceholderPage(ttk.Frame):
    def __init__(self, master, num="", name="", desc="", status="待开发"):
        super().__init__(master)
        self._build(num, name, desc, status)

    def _build(self, num, name, desc, status):
        pad = {"padx": 20, "pady": 8}

        ttk.Label(self, text=f"{name}",
                  font=("Microsoft YaHei", 14, "bold"))\
            .grid(row=0, column=0, sticky="w", padx=20, pady=(24, 8))

        badge_color = "#3B6D11" if status == "已实现" else "#888780"
        ttk.Label(self, text=f"● {status}", foreground=badge_color,
                  font=("Microsoft YaHei", 11))\
            .grid(row=1, column=0, sticky="w", padx=20, pady=(0, 12))

        ttk.Label(self, text="功能说明", font=("Microsoft YaHei", 11, "bold"))\
            .grid(row=2, column=0, sticky="w", padx=20, pady=(8, 2))
        ttk.Label(self, text=desc, wraplength=520, justify="left",
                  font=("Microsoft YaHei", 10))\
            .grid(row=3, column=0, sticky="w", padx=20)

        if status != "已实现":
            ttk.Label(self, text="这一功能会在后续课程中逐步实现。",
                      foreground="#888780", font=("Microsoft YaHei", 10))\
                .grid(row=4, column=0, sticky="w", padx=20, pady=(16, 0))
