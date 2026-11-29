"""
toolbox/core_backdoor.py
功能 10：后门控制 —— 纯算法层（不依赖 GUI）

============================================================
先说清楚：这是什么，以及为什么能碰
============================================================
"后门"是**恶意软件**。在别人电脑上植入后门 = 犯罪，
中国《刑法》285 条第三款专门针对"故意制作、传播"这类程序，
最高七年。本代码**不是**给你去用的，是给你**看懂它怎么运作**的 ——
只有知道攻击怎么发生，才知道怎么防。

本功能全程只做一件事：**在 127.0.0.1 上，自己控制自己**。
受控端和控制端都在你这台机器上，受控端也只监听回环地址，
外部网络根本连不进来。

============================================================
两个角色
============================================================
    受控端（被控机器 / agent / 肉鸡）
        跑了后门程序的那台机器，监听一个端口，等着被连。
    控制端（攻击者 / C2 服务器）
        主动连上去，发命令，收结果。

    C2 = Command & Control，指挥控制服务器。
    真实木马连的不是某个人的电脑，是攻击者的 C2 服务器，
    由 C2 统一下发指令（所以叫"僵尸网络" botnet）。

============================================================
正向连接 vs 反向连接（重点概念）
============================================================
    正向（本功能演示的）：
        受控端监听 → 控制端连进去
        问题：受控端在内网 / 有防火墙 / 做了 NAT，控制端根本连不上。
              你连不上公司内网的电脑，就是因为这个。

    反向（真实木马几乎都用它）：
        控制端监听 → 受控端主动连出来
        为什么能穿透：防火墙的默认策略是
        **"内网主动访问外网放行，外网主动访问内网拦截"**。
        受控端主动往外连，属于"内网访问外网"，直接放行。

    一句话记住：
        正向 = 我敲你家的门（可能被门禁拦下）
        反向 = 你自己从家里走出来找我（出门没人拦）

============================================================
协议：为什么必须自己定格式
============================================================
TCP 是**字节流**，没有"消息"的概念。你 send 三次，对方：
    可能一次 recv 就全收完（粘包）
    也可能一次只收到半条（拆包）
所以必须自己定义边界。最经典的做法就是**长度前缀法**：

    [4 字节：正文长度（大端）][正文：UTF-8 JSON]
       ↑ 先读固定 4 字节知道后面有多少，再按这个数读够

之所以用大端（网络字节序，`struct` 里写 `!`），是为跨平台一致：
x86 是小端，不同机器直接传二进制长度会解析出错。
这个坑叫"字节序"，所有网络协议（含 IP 头）都要处理。

============================================================
防御视角：后门会留下什么痕迹
============================================================
1. 端口：netstat -ano 能看到异常监听（本功能 9999）
2. 进程：tasklist 里多一个不认识的进程
3. 流量：往外发的连接，防火墙日志会记
4. 文件：后门本体躺在磁盘上

所以真正的木马会做隐藏（端口复用、进程注入、无文件落地），
那是另一个层面的对抗，本功能不做 —— 我们故意让它"看得见"，
方便你理解原理。
============================================================
"""
import base64
import json
import locale
import platform
import socket
import struct
import subprocess
import tempfile
import threading
from datetime import datetime
from pathlib import Path

# ---------- 协议 ----------
HEADER = struct.Struct("!I")            # ! = 大端（网络字节序），I = 4 字节无符号整数
MAX_MSG = 32 * 1024 * 1024              # 单条消息上限，防恶意超大包撑爆内存
MAX_FILE = 8 * 1024 * 1024              # 单文件上限 8MB
DEFAULT_HOST = "127.0.0.1"              # 只允许本机，外部连不进来
DEFAULT_PORT = 9999


def send_msg(sock, obj):
    """发一条消息：4 字节长度 + JSON 正文"""
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sock.sendall(HEADER.pack(len(data)) + data)


def _recv_exact(sock, n):
    """收满 n 字节才返回 —— TCP 不保证一次 recv 就够"""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:          # 对方关闭连接
            return None
        buf += chunk
    return buf


def recv_msg(sock):
    """收一条消息。连接关闭返回 None"""
    head = _recv_exact(sock, HEADER.size)
    if head is None:
        return None
    (n,) = HEADER.unpack(head)
    if n > MAX_MSG:
        raise ValueError(f"消息过大（{n} 字节），拒绝接收")
    body = _recv_exact(sock, n)
    if body is None:
        return None
    return json.loads(body.decode("utf-8"))


# ---------- 沙箱与路径安全 ----------
def default_root():
    """
    受控端的沙箱根目录。所有文件读写、命令执行都限制在这里面。
    放在系统临时目录下，不污染项目，也不碰你的文档。
    """
    p = Path(tempfile.gettempdir()) / "toolbox_backdoor_demo"
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_path(root, rel):
    """
    路径穿越防护（Path Traversal）。

    控制端要 `../../Windows/win.ini` 怎么办？
    经典漏洞：直接 root / rel 拼路径，就能读到沙箱外的任意文件。

    正确做法：拼完之后 resolve() 成绝对路径，
    再确认它真的还在 root 里面（等于 root，或 root 是它的祖先）。
    """
    root = Path(root).resolve()
    target = (root / rel).resolve()
    if not (target == root or root in target.parents):
        raise ValueError(f"路径越界，只允许访问沙箱内的文件：{rel}")
    return target


# ---------- 受控端 ----------
class BackdoorServer:
    """
    受控端：监听端口，执行命令，收发文件。

    两个安全措施（教学演示也要做对）：
    1. 只绑定 127.0.0.1 —— 局域网和公网都连不上
    2. 所有文件操作限制在沙箱根目录，且做路径穿越检查
    """

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, root=None,
                 log_cb=None):
        self.host = host
        self.port = port
        self.root = Path(root) if root else default_root()
        self.root.mkdir(parents=True, exist_ok=True)
        self.log_cb = log_cb
        self.sock = None
        self.running = False
        self.log = []           # 执行过的命令 —— 后门是会留痕的

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(5)
        self.running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return f"{self.host}:{self.port}"

    def _accept_loop(self):
        while self.running:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                break                       # sock 被关闭了
            threading.Thread(target=self._handle, args=(conn, addr),
                             daemon=True).start()

    def _handle(self, conn, addr):
        try:
            with conn:
                # 连上先自报家门
                send_msg(conn, {
                    "type": "hello",
                    "host": socket.gethostname(),
                    "os": f"{platform.system()} {platform.release()}",
                    "root": str(self.root),
                })
                while True:
                    msg = recv_msg(conn)
                    if msg is None:
                        break
                    self._dispatch(conn, msg)
        except Exception:
            pass

    def _dispatch(self, conn, msg):
        t = msg.get("type")
        try:
            if t == "cmd":
                self._do_cmd(conn, msg.get("cmd", ""))
            elif t == "get":
                self._do_get(conn, msg.get("path", ""))
            elif t == "put":
                self._do_put(conn, msg.get("name", ""), msg.get("data_b64", ""))
            else:
                send_msg(conn, {"type": "error", "msg": f"不支持的消息类型：{t}"})
        except Exception as e:
            send_msg(conn, {"type": "error", "msg": str(e)})

    def _do_cmd(self, conn, cmd):
        cmd = (cmd or "").strip()
        if not cmd:
            send_msg(conn, {"type": "error", "msg": "空命令"})
            return
        self._log(f"CMD  {cmd}")
        try:
            proc = subprocess.run(cmd, shell=True, cwd=str(self.root),
                                  capture_output=True, timeout=30)
            enc = locale.getpreferredencoding(False) or "utf-8"
            send_msg(conn, {
                "type": "cmd_out", "ok": True, "cmd": cmd,
                "out": proc.stdout.decode(enc, errors="replace"),
                "err": proc.stderr.decode(enc, errors="replace"),
                "code": proc.returncode,
            })
        except subprocess.TimeoutExpired:
            send_msg(conn, {"type": "cmd_out", "ok": False, "cmd": cmd,
                            "out": "", "err": "命令执行超时（30 秒）", "code": -1})

    def _do_get(self, conn, rel):
        """控制端要下载文件"""
        p = safe_path(self.root, rel)
        if not p.is_file():
            send_msg(conn, {"type": "error", "msg": f"文件不存在：{rel}"})
            return
        if p.stat().st_size > MAX_FILE:
            send_msg(conn, {"type": "error", "msg": "文件超过 8MB 上限"})
            return
        data = p.read_bytes()
        self._log(f"GET  {rel}  ({len(data)} 字节)")
        send_msg(conn, {"type": "get_data", "ok": True, "name": rel,
                        "size": len(data),
                        "data_b64": base64.b64encode(data).decode("ascii")})

    def _do_put(self, conn, rel, b64):
        """控制端要上传文件"""
        data = base64.b64decode(b64 or "")
        if len(data) > MAX_FILE:
            send_msg(conn, {"type": "error", "msg": "文件超过 8MB 上限"})
            return
        p = safe_path(self.root, rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        self._log(f"PUT  {rel}  ({len(data)} 字节)")
        send_msg(conn, {"type": "put_ack", "ok": True, "path": rel,
                        "size": len(data)})

    def _log(self, line):
        stamp = f"{datetime.now():%H:%M:%S}  {line}"
        self.log.append(stamp)
        if self.log_cb:
            self.log_cb(stamp)

    def list_files(self):
        """沙箱里有哪些文件（控制端"列目录"用）"""
        return sorted(p.name for p in self.root.iterdir() if p.is_file())

    def stop(self):
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# ---------- 控制端 ----------
class BackdoorClient:
    """控制端：连上受控端，发命令、传文件"""

    def __init__(self, timeout=10.0):
        self.sock = None
        self.timeout = timeout

    def connect(self, host=DEFAULT_HOST, port=DEFAULT_PORT):
        self.sock = socket.create_connection((host, port), timeout=self.timeout)
        return recv_msg(self.sock) or {}    # 受控端主动发的第一条 hello

    def cmd(self, command):
        send_msg(self.sock, {"type": "cmd", "cmd": command})
        return recv_msg(self.sock)

    def get(self, rel):
        send_msg(self.sock, {"type": "get", "path": rel})
        return recv_msg(self.sock)

    def put(self, rel, data: bytes):
        send_msg(self.sock, {"type": "put", "name": rel,
                             "data_b64": base64.b64encode(data).decode("ascii")})
        return recv_msg(self.sock)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


# ---------- 预置命令（页面下拉框用）----------
def preset_commands():
    win = platform.system() == "Windows"
    return [
        ("whoami", "当前登录的用户名"),
        ("hostname", "计算机名"),
        ("ipconfig" if win else "ifconfig", "网卡 / IP 配置"),
        ("dir" if win else "ls -la", "列出沙箱目录"),
        ("echo %CD%" if win else "pwd", "当前工作目录"),
        ("tasklist" if win else "ps aux", "运行中的进程"),
        ("systeminfo" if win else "uname -a", "系统信息"),
    ]
