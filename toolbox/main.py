"""
toolbox/main.py
Python 综合项目工具箱 · 主窗口

左：13 项功能菜单（按渗透测试 5 步流水线分组）
右：内容区，点击菜单切换页面

新增功能：① pages.py 里加 Page 类 ② IMPLEMENTED 里注册编号
"""
import tkinter as tk
from tkinter import ttk

from .core_report import register
from .pages import (HomePage, PasswordPage, HostScanPage, PortScanPage,
                    IpQueryPage, IpInfoPage, WhoisPage, SubDomainPage,
                    CrawlerPage, BlindSqliPage, DumpPage, BackdoorPage,
                    SshBrutePage, DirScanPage, ReportPage, PlaceholderPage)

# 编号 → 页面类（已实现的才注册）
IMPLEMENTED = {
    "1": PasswordPage,
    "2": CrawlerPage,       # 多线程爬虫（scrape.center 电影）
    "3": HostScanPage,
    "4": PortScanPage,
    "5": IpQueryPage,      # IP 查询（地理位置）
    "6": IpInfoPage,       # IP 信息查询（网络归属）
    "7": WhoisPage,        # whois 查询（域名注册信息）
    "8": BlindSqliPage,    # 布尔盲注（自带本地靶场）
    "9": DumpPage,         # 数据库脱库（盲注拖库，复用同一靶场）
    "10": BackdoorPage,    # 后门控制（本机 127.0.0.1 演示 C2 通信）
    "11": SshBrutePage,    # SSH 暴破（自带本地靶场）
    "12": SubDomainPage,   # 子域名爆破（DNS 字典枚举）
    "13": DirScanPage,     # 目录/敏感文件扫描（自带本地靶场）
    "14": ReportPage,      # 渗透报告生成（汇总各功能结果，导出 HTML）
}

# 菜单结构：(分组名, [(编号, 名称, 说明)])
MENU = [
    ("信息收集 · 被动", [
        ("7",  "whois 查询",    "查域名的注册人、注册商、注册邮箱、到期时间。"),
        ("12", "子域名爆破",    "字典 + DNS 解析，扒出目标所有子域名（如 dev/mail/test）。"),
        ("5",  "IP 查询",       "查 IP 的地理位置：国家、省份、城市、经纬度。"),
        ("6",  "IP 信息查询",   "查 IP 的归属：ASN、运营商、机房、网段。"),
    ]),
    ("扫描 · 主动", [
        ("3", "主机扫描",  "ICMP 探活 / ARP，多线程扫一个网段看哪些主机存活。"),
        ("4", "端口扫描",  "TCP 三次握手逐端口敲门，多线程，判断开放/关闭/被过滤。"),
        ("13", "目录/敏感文件扫描", "字典爆破 Web 路径，把 .git/.env/数据库备份这些「忘了删」的文件找出来。"),
    ]),
    ("爬虫", [
        ("2", "多线程爬虫", "爬取 ssr1.scrape.center 的电影信息（海报/名称/评分/分类/国家/时长/上映时间）。"),
    ]),
    ("攻击 · 利用", [
        ("8",  "布尔盲注",   "页面只回显成功/失败时，用二分法逐位猜解数据库内容。"),
        ("9",  "数据库脱库", "连接测试数据库，导出姓名/密码/手机号等表数据。"),
        ("11", "SSH 暴破",   "字典攻击 SSH 登录，多线程 + 频率控制。"),
        ("10", "后门控制",   "socket 长连接：远程执行命令 + 文件上传下载。"),
    ]),
    ("工具", [
        ("1",  "随机密码生成", "可指定位数与字符集，并评估密码强度。"),
    ]),
    ("报告 · 交付", [
        ("14", "渗透报告生成", "汇总各功能的扫描结果，导出一份 HTML 渗透测试报告。"),
    ]),
]


class ToolboxApp:
    def __init__(self, root):
        self.root = root
        root.title("Python 综合项目工具箱")
        root.geometry("960x640")
        root.minsize(900, 600)

        # 左：菜单区（固定宽）
        self.menu = ttk.Frame(root, width=230)
        self.menu.pack(side="left", fill="y")
        self.menu.pack_propagate(False)

        # 右：内容区
        self.content = ttk.Frame(root)
        self.content.pack(side="left", fill="both", expand=True)
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        # 页面缓存：创建过的页面留着不销毁，
        # 这样切来切去不会丢掉已经扫出来的结果。
        self.pages = {}
        self.home = None      # 首页（导览页），单独放，不进 pages 字典

        self._build_menu()
        self._show_home()     # 启动先看导览页

    # ---- 左侧菜单（标题固定，按钮区可滚动）----
    def _build_menu(self):
        # 标题始终可见，不滚动
        ttk.Label(self.menu, text="Python 综合工具箱",
                  font=("Microsoft YaHei", 13, "bold"))\
            .pack(padx=14, pady=(16, 4), anchor="w")

        # 可滚动区域
        canvas = tk.Canvas(self.menu, highlightthickness=0, bg="#f0f0f0")
        vsb = ttk.Scrollbar(self.menu, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)

        vsb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = ttk.Frame(canvas)
        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _on_canvas_configure(event=None):
            """inner 宽度 = canvas 可用宽度（扣除滚动条）。"""
            canvas.itemconfig(inner_id, width=canvas.winfo_width() - vsb.winfo_width())

        canvas.bind("<Configure>", _on_canvas_configure)

        # 滚动内容
        ttk.Label(inner, text="按渗透测试流程分组",
                  font=("Microsoft YaHei", 9), foreground="#888780")\
            .pack(padx=14, pady=(0, 10), anchor="w")

        ttk.Button(inner, text="  首页 · 导览", width=26,
                   command=self._show_home)\
            .pack(padx=14, pady=(0, 10), anchor="w")

        for group, items in MENU:
            ttk.Label(inner, text=group, font=("Microsoft YaHei", 10, "bold"))\
                .pack(padx=14, pady=(10, 2), anchor="w")
            for num, name, desc in items:
                label = f"  {name}"
                btn = ttk.Button(inner, text=label, width=26,
                                 command=lambda n=num, nm=name, d=desc: self._show(n, nm, d))
                btn.pack(padx=14, pady=1, anchor="w")

        def _on_inner_configure(event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))
        inner.bind("<Configure>", _on_inner_configure)

        # 鼠标滚轮：只要指针落在左侧菜单区（包括按钮、分组标题上），就滚动菜单。
        # 不能用 canvas 的 <Enter>/<Leave> —— 指针移到按钮上时 canvas 会收到 Leave，
        # 滚轮当场失效。改成按屏幕坐标判断指针在哪个控件上，属于菜单区才滚。
        def _on_mousewheel(event):
            # 注意：winfo_containing 是控件方法，self 是应用对象不是控件，
            # 所以必须挂在 self.menu 上调用。
            widget = self.menu.winfo_containing(event.x_root, event.y_root)
            path = str(self.menu)
            # 必须比到路径分隔符 '.'，不能只用 startswith(path)：
            # 控件路径形如 .!frame / .!frame2，".!frame2".startswith(".!frame") 是 True，
            # 会把内容区的控件误判成菜单区的（和目录扫描里 index.html 含 .ht 同一类错）。
            if widget is None or not (str(widget) == path
                                      or str(widget).startswith(path + ".")):
                return          # 指针不在菜单区，交给别人处理
            step = -1 if event.delta > 0 else 1     # 兼容触控板的小 delta
            canvas.yview_scroll(step, "units")
            return "break"

        self.menu.bind_all("<MouseWheel>", _on_mousewheel)

    # ---- 首页：导览页，显示当前进度 ----
    def _show_home(self):
        if self.home is None:
            self.home = HomePage(self.content, menu=MENU, on_goto=self._show,
                                 get_pages=lambda: self.pages)
            self.home.grid(row=0, column=0, sticky="nsew")
        self.home.refresh()      # 每次回到首页都刷新"已用过哪些功能"
        self.home.tkraise()

    # ---- 右侧内容区（页面缓存：切换不丢结果）----
    def _show(self, num, name, desc):
        if num not in self.pages:
            # 第一次点这个菜单才创建，之后一直复用同一个实例
            if num in IMPLEMENTED:
                page = IMPLEMENTED[num](self.content)
            else:
                page = PlaceholderPage(self.content, num, name, desc, status="待开发")
            page.grid(row=0, column=0, sticky="nsew")   # 所有页面叠在同一格
            self.pages[num] = page

            # 报告生成器：页面只要声明了 REPORT_SECTION 并且有 report_rows()，
            # 就自动登记进去。各功能页面因此不需要写任何注册代码。
            section = getattr(page, "REPORT_SECTION", None)
            if section and callable(getattr(page, "report_rows", None)):
                register(section, page.report_rows)

        self.pages[num].tkraise()   # 把要看的那个提到最上层（不是销毁重建）


def main():
    root = tk.Tk()
    ToolboxApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
