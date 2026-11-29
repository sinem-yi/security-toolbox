"""
功能 11 的专用靶场：一个只有"认证"功能的迷你 SSH 服务端。

==============================================================================
为什么自己写靶场，而不是启用 Windows 自带的 OpenSSH Server？
==============================================================================

启用真 sshd 要管理员权限、要建测试账号、要改防火墙，注意力全跑到环境搭建上。
而且真 sshd 一旦开着 22 端口，就是给自己机器开了个长期攻击面 —— 做完这个功能
你可能就忘了关。

自己写这个靶场有三个额外好处：

  1. 它能**精确控制密码**，你能事先知道"正确答案是什么"，
     这样暴破跑完了才知道工具到底对不对。真 sshd 你得先记住自己设的密码。
  2. 它能**模拟真实的防御机制**：失败延迟、失败 N 次后封禁。
     这些在真 sshd 上要么没有、要么要装 fail2ban 才有。
  3. 它**只做认证，拒绝执行任何命令**（见 check_channel_request）。
     即使被人连上，也拿不到 shell —— 从根上消除了被滥用的可能。

==============================================================================
SSH 认证到底发生了什么（理解这个才能理解暴破为什么慢）
==============================================================================

一次 SSH 登录，在"你输入密码"之前还有三步：

  1. TCP 三次握手
  2. 协议版本协商    客户端 ←→ 服务端互换 "SSH-2.0-OpenSSH_8.9" 这样的 banner
  3. 密钥交换(KEX)   双方协商出一个对称密钥，之后所有通信都加密
                     —— 这一步要做若干次大数运算，是整个流程里最慢的
  4. 用户认证        客户端发用户名密码，服务端回 SUCCESS / FAILURE

关键点：**KEX 每次连接都要重做一遍**，服务端不会因为你是老客户就省掉。
所以暴破 100 个密码 = 100 次完整握手 + 100 次 KEX + 100 次认证。
这就是为什么 SSH 暴破比 web 表单暴破慢得多 —— web 表单一次 POST 就完了，
而这里每个猜测都要付一次加密握手的代价。

对比一下：
    Web 表单暴破    ~5ms/次   （就一个 HTTP POST）
    SSH 暴破        ~200ms/次 （含 KEX + 服务端人为延迟）

==============================================================================
真实服务器的两道防线，本靶场都实现了
==============================================================================

防线一：失败延迟（fail_delay）
    认证失败后服务端故意 sleep 一下再回应。人类用户根本感知不到，
    但机器暴破每次都要等，1000 个密码就多等 1000 × 延迟。
    OpenSSH 默认是 0，但很多服务器会设成 1~3 秒。

防线二：失败计数封禁（lock_after）
    同一个来源 IP 失败 N 次后直接拒绝连接。这就是 fail2ban 的原理
    （fail2ban 是读日志发现失败太多，然后调 iptables 把 IP 封了）。
    封了之后客户端看到的现象是"连不上"或"握手立刻失败"，
    而不是"密码错误" —— 攻击工具必须能区分这两者，否则会傻傻地继续试。

==============================================================================
法律红线
==============================================================================
本靶场只监听 127.0.0.1（本机回环），外部机器连不上。
《刑法》第 285 条：非法侵入计算机信息系统罪，三年以下有期徒刑或拘役。
对不属于自己的机器做 SSH 暴破是明确的违法行为。
"""

import socket
import threading
import time

import paramiko

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2222

# 内置测试账号。密码故意选常见的弱密码 —— 它们都出自真实泄露密码库的高频榜单，
# 这也是真实世界中账号被攻破的头号原因：不是算法被破解，是人爱用这些密码。
DEFAULT_ACCOUNTS = {
    "admin": "123456",
    "root": "toor",
    "test": "test123",
    "testuser": "Passw0rd",
    "git": "git",
}


class _AuthOnlyServer(paramiko.ServerInterface):
    """
    只做认证的服务端接口。

    paramiko 要求你必须实现 ServerInterface 的若干方法来决定"允许什么"。
    我们不实现的那些（比如 check_channel_exec_request）paramiko 会默认拒绝，
    但为了明确，这里把 channel 请求显式拒掉 —— 谁都别想拿到 shell。
    """

    def __init__(self, accounts, state, lock, fail_delay, lock_after, log,
                 ip=None, on_fail=None):
        self._accounts = accounts
        self._state = state      # {"fails": {ip: n}, "locked": {ip: True}}
        self._lock = lock
        self._fail_delay = fail_delay
        self._lock_after = lock_after
        self._log = log
        self._ip = ip
        self._on_fail = on_fail
        self.user = None

    def check_auth_password(self, username, password):
        if self._accounts.get(username) == password:
            self.user = username
            self._log(f"AUTH OK     {username}")
            return paramiko.AUTH_SUCCESSFUL

        # 失败：先睡一会儿（防线一），再回应
        if self._fail_delay > 0:
            time.sleep(self._fail_delay)
        self._log(f"AUTH FAIL   {username}:{password}")
        # 计一次失败，达到阈值就把来源封了（防线二，fail2ban 的思路）
        if self._on_fail is not None:
            self._on_fail()
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        # 只接受密码认证，不接受密钥 —— 我们测的就是密码暴破
        return "password"

    def check_channel_request(self, kind, chanid):
        # 拒绝一切通道请求（session / direct-tcpip / forwarded-tcpip ...）
        # 这样即使认证成功了，客户端也开不了 shell、做不了端口转发。
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        return False

    def check_channel_exec_request(self, channel, command):
        return False

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return False


class SshTarget:
    """
    迷你 SSH 靶场服务端。

    用法：
        t = SshTarget()
        addr = t.start()     # 返回 ("127.0.0.1", 2222)
        ... 暴破 ...
        t.stop()
    """

    def __init__(self, accounts=None, host=DEFAULT_HOST, port=DEFAULT_PORT,
                 fail_delay=0.2, lock_after=0, timeout=10.0):
        """
        accounts   : {用户名: 正确密码}
        fail_delay : 认证失败后延迟多少秒再回应（模拟真实服务器的防线一）
                     0 表示不延迟（演示时跑得快，但看不出"暴破为什么慢"）
        lock_after : 失败多少次后封禁该来源（防线二）。0 表示不封禁。
        """
        self.accounts = dict(accounts or DEFAULT_ACCOUNTS)
        self.host = host
        self.port = port
        self.fail_delay = fail_delay
        self.lock_after = lock_after
        self.timeout = timeout

        self._sock = None
        self._running = False
        self._thread = None
        self._pool = []
        self._state = {"fails": {}, "locked": set()}
        self._lock = threading.Lock()
        self._host_key = None
        self.log_lines = []
        self.stats = {"ok": 0, "fail": 0, "blocked": 0}

    # ---------- 生命周期 ----------
    def start(self):
        if self._running:
            return (self.host, self.port)

        # RSA 2048 的 host key。生成要几百毫秒，只在首次启动时做一次。
        if self._host_key is None:
            self._host_key = paramiko.RSAKey.generate(2048)

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)          # 暴破会瞬间来很多连接，队列要大
        self._sock.settimeout(0.5)
        self._running = True

        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        self._log(f"靶场已启动 {self.host}:{self.port} "
                  f"(账号 {len(self.accounts)} 个, 失败延迟 {self.fail_delay}s, "
                  f"封禁阈值 {self.lock_after or '不封禁'})")
        return (self.host, self.port)

    def stop(self):
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        for t in self._pool:
            try:
                t.close()
            except Exception:
                pass
        self._pool.clear()
        self._log("靶场已停止")

    @property
    def running(self):
        return self._running

    # ---------- 内部 ----------
    def _log(self, msg):
        line = f"{time.strftime('%H:%M:%S')}  {msg}"
        self.log_lines.append(line)
        if len(self.log_lines) > 500:
            self.log_lines.pop(0)

    def _serve(self):
        while self._running:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception:
                break

            ip = addr[0]

            # 防线二：已被封禁的来源，accept 之后直接断掉。
            # 客户端会看到"连接上了一握手就死"，这正是被 fail2ban 封了的真实表现。
            with self._lock:
                blocked = ip in self._state["locked"]
            if blocked:
                self.stats["blocked"] += 1
                try:
                    conn.close()
                except Exception:
                    pass
                continue

            th = threading.Thread(target=self._handle, args=(conn, ip),
                                  daemon=True)
            th.start()

    def _handle(self, conn, ip):
        transport = None
        try:
            transport = paramiko.Transport(conn)
            transport.add_server_key(self._host_key)
            server = _AuthOnlyServer(
                self.accounts, self._state, self._lock,
                self.fail_delay, self.lock_after, self._log,
                ip=ip, on_fail=lambda: self.note_fail(ip),
            )
            self._pool.append(transport)
            transport.start_server(server=server)

            # 等客户端认证。认证完（或失败若干次）客户端会自己断开。
            deadline = time.time() + self.timeout
            while time.time() < deadline:
                if not transport.is_active():
                    break
                if server.user is not None:      # 认证成功
                    break
                time.sleep(0.05)

        except Exception as e:
            # 暴破时大量连接会被中途取消（试中密码后剩余任务被 cancel），
            # 这种"客户端话没说完就跑"是正常现象，记下来会刷屏，静默即可。
            msg = str(e)
            if "banner" in msg.lower() or "EOF" in msg:
                pass
            else:
                self._log(f"连接异常 {type(e).__name__}: {e}")
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
                # 及时从池里摘掉，否则长跑时连接对象会一直堆积
                try:
                    self._pool.remove(transport)
                except ValueError:
                    pass

    def note_fail(self, ip):
        """由外部（本靶场不主动调用，留给 UI 演示封禁用）记录一次失败"""
        with self._lock:
            n = self._state["fails"].get(ip, 0) + 1
            self._state["fails"][ip] = n
            if self.lock_after and n >= self.lock_after:
                self._state["locked"].add(ip)
                self._log(f"封禁 {ip}（失败 {n} 次，达到阈值 {self.lock_after}）")
            return n

    def unblock(self, ip="127.0.0.1"):
        """解封（演示用：让你能反复测试封禁逻辑）"""
        with self._lock:
            self._state["locked"].discard(ip)
            self._state["fails"][ip] = 0
        self._log(f"已解封 {ip}")


def start_server(port=DEFAULT_PORT, accounts=None, fail_delay=0.2,
                 lock_after=0):
    """便捷函数：起一个靶场，返回 (server 对象, (host, port))"""
    srv = SshTarget(accounts=accounts, port=port,
                    fail_delay=fail_delay, lock_after=lock_after)
    addr = srv.start()
    return srv, addr
