"""
toolbox/core_scan.py
功能 3 + 功能 4 的纯算法层（不依赖 GUI，可单独测试 / 命令行复用）

功能 4 端口扫描原理（课 2）：
  对端口发 TCP 连接请求
    连上(connect_ex 返回 0) -> open    开放
    被拒绝(返回非 0)        -> closed  关闭
    超时                    -> filtered 被防火墙过滤

功能 3 主机扫描原理（课 2）：
  对一个 IP 段里的每个地址做"探活"，谁应答谁就在线。两种探法：
    ICMP = 发 ping 包（问"这台机器通不通"）—— 最准，但 Windows 常被防火墙挡
    TCP  = 敲几个常见端口（问"这机器上有程序在听吗"）—— 不需要管理员权限，更通用
"""
import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

# 常见端口 → 服务（课 2 的对照表）
COMMON_SERVICES = {
    21:    "FTP 文件传输",
    22:    "SSH 远程登录",
    23:    "Telnet 远程登录（明文，高危）",
    25:    "SMTP 邮件发送",
    53:    "DNS 域名解析",
    80:    "HTTP 网页",
    110:   "POP3 邮件接收",
    135:   "Windows RPC",
    139:   "NetBIOS 会话",
    143:   "IMAP 邮件接收",
    443:   "HTTPS 加密网页",
    445:   "SMB 文件共享（WannaCry 曾利用）",
    1433:  "MSSQL 数据库",
    3306:  "MySQL 数据库",
    3389:  "RDP 远程桌面",
    5432:  "PostgreSQL 数据库",
    6379:  "Redis 缓存（常无密码）",
    8080:  "HTTP 代理 / 备用 Web",
    8888:  "常用 Web 管理端口",
    27017: "MongoDB 数据库",
}


def service_name(port: int) -> str:
    """查端口对应的常见服务名"""
    return COMMON_SERVICES.get(port, "—")


def scan_port(host: str, port: int, timeout: float = 0.5) -> str:
    """
    扫描单个端口。
    返回: "open" / "closed" / "filtered"
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            # connect_ex 返回 0 表示成功，不抛异常，比 connect() 干净
            return "open" if s.connect_ex((host, port)) == 0 else "closed"
    except socket.timeout:
        return "filtered"   # 超时 = 多半被防火墙挡了
    except OSError:
        return "filtered"   # 主机不可达 / 网络错误


def scan_range(host, start=1, end=1024, max_workers=100, timeout=0.5,
               progress_cb=None, result_cb=None, stop_event=None):
    """
    多线程扫描端口范围。

    progress_cb(done, total) 每扫完一个端口回调一次（进度）
    result_cb(port, state)   每扫完一个端口回调一次（结果）
    stop_event               threading.Event，set() 后尽快停止

    返回: 开放端口列表（已排序）
    """
    ports = list(range(start, end + 1))
    total = len(ports)
    done = 0
    found = []

    def work(p):
        if stop_event and stop_event.is_set():
            return p, None
        return p, scan_port(host, p, timeout)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(work, p) for p in ports]
        for f in as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            port, state = f.result()
            if state is None:
                continue
            done += 1
            if state == "open":
                found.append(port)
            if result_cb:
                result_cb(port, state)
            if progress_cb:
                progress_cb(done, total)

    return sorted(found)


# ============================================================
# 功能 3：主机扫描（多线程探活）
# ============================================================

# 探活用的"探针端口"：这些端口开启率最高，中一个就说明主机活着
PROBE_PORTS = [22, 80, 135, 139, 443, 445, 1433, 3306, 3389, 8080]


def local_ip() -> str:
    """
    取本机在局域网里的 IP。
    技巧：建一个 UDP socket 去"连"外网（不会真发包），
    系统为了路由它就会告诉你本机该用哪块网卡的 IP。
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def guess_local_network() -> str:
    """根据本机 IP 猜一个 /24 网段（家用路由器最常见的掩码）"""
    return ".".join(local_ip().split(".")[:3]) + ".0/24"


def parse_target(text: str):
    """
    把用户写的目标文本解析成 IP 列表。支持 4 种写法：

        "192.168.1.10"      单个 IP
        "192.168.1.0/24"    CIDR 网段（254 台）
        "192.168.1.1-254"   最后一段范围
        "192.168.1.*"       通配

    解析不了就抛 ValueError（由界面层弹窗提示）。
    """
    text = text.strip()
    if not text:
        raise ValueError("目标网段不能为空")

    if "/" in text:                                   # CIDR
        net = ipaddress.ip_network(text, strict=False)
        hosts = [str(h) for h in net.hosts()]
        return hosts if hosts else [str(net.network_address)]

    m = re.match(r"^(\d+\.\d+\.\d+)\.(\d+)\s*-\s*(\d+)$", text)   # 1-254
    if m:
        pre, a, b = m.group(1), int(m.group(2)), int(m.group(3))
        if a > b:
            a, b = b, a
        return [f"{pre}.{i}" for i in range(max(a, 0), min(b, 255) + 1)]

    m = re.match(r"^(\d+\.\d+\.\d+)\.\*$", text)      # 通配
    if m:
        return [f"{m.group(1)}.{i}" for i in range(1, 255)]

    try:                                              # 单个 IP
        ipaddress.ip_address(text)
        return [text]
    except ValueError:
        raise ValueError(f"无法识别的目标格式：{text}\n"
                         f"正确写法示例：192.168.1.0/24  或  192.168.1.1-254")


def ping_once(host: str, timeout: float = 1.0):
    """
    ICMP 探活：调用系统自带的 ping 命令。
    为什么不用 Python 自己发 ICMP 包？—— Windows 上发原始包需要管理员权限，
    而系统 ping 命令不需要，跨平台还稳。

    返回: (是否存活, TTL值或None)
    TTL 很有用：每过一个路由器减 1，所以能从剩余值反推对方系统（课 1 讲过）。
    """
    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
        kw = {"creationflags": subprocess.CREATE_NO_WINDOW}   # 不弹黑框
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
        kw = {}
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout + 2, encoding="utf-8",
                             errors="ignore", **kw)
    except Exception:
        return False, None

    text = (out.stdout or "") + (out.stderr or "")
    m = re.search(r"[Tt][Tt][Ll][=:\s]+(\d+)", text)
    ttl = int(m.group(1)) if m else None

    # 判活要"双条件"：命令返回 0 且 真的收到了带 TTL 的回复包。
    # 只靠 returncode 会误报——虚拟网卡、临时地址有时让 ping 返回 0 却没有真正应答。
    return (out.returncode == 0 and ttl is not None), ttl


def guess_os(ttl):
    """从 TTL 反推对方操作系统（课 1 的知识点：起始值 Windows=128 / Linux=64）"""
    if ttl is None:
        return "—"
    if ttl <= 64:
        return f"Linux/Unix (TTL={ttl})"
    if ttl <= 128:
        return f"Windows (TTL={ttl})"
    return f"其他设备 (TTL={ttl})"


def tcp_probe_host(host: str, ports=None, timeout: float = 0.4):
    """
    TCP 探活：敲几个常见端口，只要有一个开着就说明这台机器活着（而且还顺带
    知道了它跑了什么服务——这就是课 7 说的"主机扫描 → 端口扫描"的自然衔接）。
    """
    return [p for p in (ports or PROBE_PORTS) if scan_port(host, p, timeout) == "open"]


def resolve_name(host: str, timeout: float = 0.6):
    """反向 DNS：由 IP 查主机名（查不到就算了，不影响存活判断）"""
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(host)[0]
    except Exception:
        return "—"
    finally:
        socket.setdefaulttimeout(old)


def probe_host(host: str, method: str = "tcp", timeout: float = 0.4):
    """
    探活单台主机，返回信息字典。

    method: "tcp"（敲常见端口）/ "icmp"（ping）/ "both"（两种都来）
    """
    info = {"ip": host, "alive": False, "open_ports": [],
            "ttl": None, "os": "—", "name": "—"}

    if method in ("tcp", "both"):
        info["open_ports"] = tcp_probe_host(host, PROBE_PORTS, timeout)
        info["alive"] = bool(info["open_ports"])      # 有端口开着 = 一定活着

    if method in ("icmp", "both"):
        alive, ttl = ping_once(host, max(timeout, 0.6))
        info["ttl"] = ttl
        info["os"] = guess_os(ttl)
        info["alive"] = info["alive"] or alive

    if info["alive"]:
        info["name"] = resolve_name(host)
    return info


def scan_hosts(targets, method="tcp", max_workers=100, timeout=0.4,
               progress_cb=None, result_cb=None, stop_event=None):
    """
    多线程扫一批主机。回调风格与 scan_range 完全一致（复用同一套 UI 套路）。

    progress_cb(done, total)  每测完一台回调
    result_cb(info)           每测完一台回调（info 是 probe_host 返回的字典）
    """
    total = len(targets)
    done = 0
    alive = []

    def work(h):
        if stop_event and stop_event.is_set():
            return None
        return probe_host(h, method, timeout)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(work, h) for h in targets]
        for f in as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            info = f.result()
            if info is None:
                continue
            done += 1
            if info["alive"]:
                alive.append(info)
            if result_cb:
                result_cb(info)
            if progress_cb:
                progress_cb(done, total)

    # 按 IP 数值大小排序，看起来才像 1、2、3... 而不是乱序
    try:
        alive.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
    except ValueError:
        pass
    return alive
