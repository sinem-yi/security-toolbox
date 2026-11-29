"""
toolbox/core_subdomain.py
功能 12：子域名爆破 —— 纯算法层（不依赖 GUI，可单独测试 / 命令行复用）

============================================================
原理（配合课 1 的 DNS 那节一起看）
============================================================
DNS 是互联网的"电话簿"：把好记的名字翻译成 IP。
域名是分层的，以 mail.example.com 为例：
    com       顶级域（TLD）
    example   二级域（你买的那一个）
    mail      三级域，也就是"子域名"

企业建站时习惯给不同业务开不同子域名：
    www.example.com    官网
    mail.example.com   邮箱
    oa.example.com     内部办公系统
    test.example.com   测试环境（常常忘了关，漏洞最多）
    dev / staging / uat / backup / db ...

这些名字不会主动公开，但**DNS 解析本身是公开的**——
只要猜对名字，问一句"这个名字在不在"，就能把它挖出来。这就是子域名爆破。
它属于"被动信息收集"：全程只是问公开的 DNS 服务器，不碰目标主机一个包。

============================================================
三个必须懂的实战概念（不懂就会得到一堆假结果）
============================================================
1. 泛解析（Wildcard DNS）
   管理员配了 *.example.com，于是**任何名字**都能解析出 IP。
   不处理的话，爆破出来的结果 100% 全是假货——你把不存在的名字也当成找到了。
   解法：先拿一串随机字符去试（比如 x8fk2m9q.example.com）。
   连这都能解析出来，说明开了泛解析；之后凡是解析到同一批 IP 的，一律判"假"。

2. 悬空 CNAME（Dangling CNAME）→ 子域名劫持
   CNAME 是"别名记录"：shop.example.com 实际指向某家云服务的地址。
   如果企业在云上把站点删了，却忘了删这条 CNAME，
   攻击者就能去那家云上抢注这个名字——别人的子域名归你了。
   特征：**有 CNAME，但解析不出 IP**。这是高危信号，本工具会单独标出来。

3. CNAME 指向第三方 = 资产托管线索
   cdn.example.com 的 CNAME 指向 akamai / aliyun / github.io，
   说明这块业务托管在外部，是重点排查对象（也是劫持的高发区）。
============================================================
"""
import random
import socket
import string
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import dns.resolver
    import dns.exception
    HAS_DNSPYTHON = True
except ImportError:                       # 没装 dnspython 也能跑，退化成系统解析
    HAS_DNSPYTHON = False

# 每个线程独享一个 Resolver：dnspython 的查询对象不宜跨线程共用
_local = threading.local()


def normalize_domain(text: str) -> str:
    """
    把用户输入洗成一个干净的域名。
    能处理：http://www.baidu.com/xxx 、 HTTPS://Baidu.COM:443/ 、带尾点的 baidu.com. 等
    """
    if not text:
        return ""
    s = text.strip().lower()
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    # 砍掉路径、端口、查询串
    for cut in ("/", "?", "#", ":", " "):
        if cut in s:
            s = s.split(cut)[0]
    s = s.strip().rstrip(".")
    # 爆破时一般从主域名开始，www 会作为字典里的第一条单独试
    if s.startswith("www."):
        s = s[4:]
    return s


def _resolver(timeout: float):
    """取当前线程的 Resolver（没有就建一个）。"""
    r = getattr(_local, "resolver", None)
    if r is None or r.timeout != timeout:
        r = dns.resolver.Resolver()
        r.timeout = timeout
        r.lifetime = timeout
        _local.resolver = r
    return r


def _resolve_dns(name: str, timeout: float, retries: int) -> dict:
    """用 dnspython 解析一个名字。返回统一结构，不抛异常。"""
    out = {"host": name, "ips": [], "cnames": [], "error": ""}

    for attempt in range(retries + 1):
        try:
            resolver = _resolver(timeout)

            # ---- A 记录（域名 -> IPv4）----
            try:
                ans = resolver.resolve(name, "A")
                # canonical_name 是 DNS 应答里的"最终规范名"，
                # 跟我们问的不一样 => 说明中途经过了 CNAME 跳转
                canon = str(ans.canonical_name).rstrip(".")
                if canon and canon != name.rstrip("."):
                    out["cnames"].append(canon)
                for rdata in ans:
                    out["ips"].append(rdata.address)
            except dns.resolver.NXDOMAIN:
                out["error"] = "不存在（NXDOMAIN）"
                return out
            except dns.resolver.NoAnswer:
                # 名字在，但没有 A 记录（可能只有 CNAME / MX / TXT）
                pass
            except dns.resolver.NoNameservers:
                out["error"] = "所有 DNS 服务器都无响应"
                return out
            except dns.exception.Timeout:
                if attempt >= retries:
                    out["error"] = "解析超时"
                    return out
                continue

            # ---- CNAME 记录（单独查，抓"悬空 CNAME"）----
            try:
                cans = resolver.resolve(name, "CNAME")
                for rdata in cans:
                    t = str(rdata.target).rstrip(".")
                    if t and t not in out["cnames"]:
                        out["cnames"].append(t)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers, dns.exception.Timeout):
                pass

            return out

        except Exception as e:                      # 兜底：任何意外都不让程序崩
            out["error"] = f"{type(e).__name__}: {e}"
            return out

    return out


def _resolve_socket(name: str) -> dict:
    """降级方案：没装 dnspython 时用系统解析（拿不到 CNAME 链，但能用）。"""
    out = {"host": name, "ips": [], "cnames": [], "error": ""}
    try:
        host, aliases, ips = socket.gethostbyname_ex(name)
        out["ips"] = list(ips)
        out["cnames"] = [a for a in aliases if a.lower() != name.lower()]
    except socket.gaierror:
        out["error"] = "不存在"
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def resolve(name: str, timeout: float = 3.0, retries: int = 1) -> dict:
    """
    解析一个域名，返回统一结构：
        {
          "ok":       bool   —— 有没有解析到 IP
          "host":     str    —— 被解析的完整域名
          "ips":      [str]  —— A 记录（IPv4）列表
          "cnames":   [str]  —— CNAME 链
          "dangling": bool   —— 有 CNAME 却没 IP（子域名劫持风险！）
          "error":    str    —— 失败原因，成功时为空
        }
    """
    out = (_resolve_dns(name, timeout, retries) if HAS_DNSPYTHON
           else _resolve_socket(name))
    out["ok"] = bool(out["ips"])
    out["dangling"] = bool(out["cnames"]) and not out["ips"]
    if out["ok"] or out["dangling"]:
        out["error"] = ""
    return out


def detect_wildcard(domain: str, timeout: float = 3.0, rounds: int = 2) -> dict:
    """
    检测目标是否开了泛解析（*.domain）。

    做法：造几串随机字符当子域名去解析。随机串不可能真实存在，
    如果它都能解析出 IP，那目标一定开了泛解析。

    返回 {"has_wildcard": bool, "ips": set}
    """
    domain = normalize_domain(domain)
    if not domain:
        return {"has_wildcard": False, "ips": set()}

    hits = []
    for _ in range(rounds):
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
        r = resolve(f"{rnd}.{domain}", timeout=timeout)
        if r["ips"]:
            hits.append(set(r["ips"]))

    if not hits:                       # 一个都没解析出来 => 没开泛解析
        return {"has_wildcard": False, "ips": set()}

    common = set(hits[0])
    for s in hits[1:]:
        common &= s
    # 多次随机串解析到相同 IP => 实锤泛解析；IP 不固定也算，只是没法精确比对
    return {"has_wildcard": True, "ips": common}


def brute(domain: str, words=None, max_workers: int = 30, timeout: float = 3.0,
          check_wildcard: bool = True,
          progress_cb=None, result_cb=None, stop_event=None):
    """
    对一个域名做子域名爆破（多线程）。

    回调风格与 core_scan / core_ip 完全一致，方便页面层直接套模板：
        progress_cb(done, total)   每解析完一个就报一次进度
        result_cb(result)          只回调"有价值的"结果（解析出 IP 或悬空 CNAME）
        stop_event                 threading.Event，点停止时置位

    返回全部命中结果（list）。
    """
    domain = normalize_domain(domain)
    if not domain:
        raise ValueError("域名为空，无法爆破")

    if words is None:
        words = DEFAULT_WORDS
    # 去重、去空、统一小写，避免浪费请求
    targets, seen = [], set()
    for w in words:
        w = str(w).strip().lower()
        if not w or w in seen:
            continue
        seen.add(w)
        targets.append((w, f"{w}.{domain}"))

    total = len(targets)
    wc = detect_wildcard(domain, timeout=timeout) if check_wildcard else \
        {"has_wildcard": False, "ips": set()}

    results, done = [], 0

    def work(word, host):
        if stop_event and stop_event.is_set():
            return None
        r = resolve(host, timeout=timeout)
        r["word"] = word
        r["wildcard"] = False
        # 解析出的 IP 与泛解析的 IP 有交集 => 判为"泛解析假货"
        if wc["has_wildcard"] and r["ips"]:
            if wc["ips"] & set(r["ips"]) or not wc["ips"]:
                r["wildcard"] = True
        return r

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(work, w, h) for w, h in targets]
        for f in as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            res = f.result()
            if res is None:
                continue
            done += 1
            if progress_cb:
                progress_cb(done, total)
            # 只有"解析出 IP"或"悬空 CNAME"才值得展示
            if res["ok"] or res["dangling"]:
                results.append(res)
                if result_cb:
                    result_cb(res)

    return results


def load_wordlist(path: str):
    """从文本文件读字典（一行一个），空行和 # 开头的注释会跳过。"""
    words = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                words.append(w)
    return words


# ============================================================
# 内置字典：常见子域名（按业务类型分组，方便你理解每一类在干嘛）
# ============================================================
DEFAULT_WORDS = [
    # 网站 / 入口
    "www", "www2", "www3", "web", "wap", "m", "mobile", "app", "apps",
    "home", "index", "site", "portal", "main", "official",
    # 邮件
    "mail", "mail1", "mail2", "webmail", "smtp", "pop", "pop3", "imap",
    "email", "mx", "mx1", "exchange",
    # 后台 / 管理（安全测试的重点）
    "admin", "administrator", "manage", "manager", "login", "signin",
    "sso", "auth", "passport", "ucenter", "account", "user", "member",
    "console", "dashboard", "panel", "cpanel", "webadmin",
    # 研发 / 测试（最容易出问题的地方）
    "dev", "develop", "developer", "development", "test", "testing", "uat",
    "stage", "staging", "pre", "prod", "product", "sit", "qa", "demo",
    "sandbox", "lab", "beta", "alpha", "debug", "trace",
    # 接口 / 服务
    "api", "api2", "apis", "openapi", "rest", "rpc", "grpc", "soap",
    "ws", "wss", "gateway", "service", "internal", "intranet",
    # 运维 / 基础设施
    "vpn", "remote", "ssh", "ftp", "sftp", "ftp2", "jenkins", "ci", "cd",
    "build", "deploy", "git", "gitlab", "github", "svn", "hg", "repo",
    "registry", "docker", "k8s", "kube", "rancher",
    # 监控 / 日志
    "monitor", "mon", "zabbix", "grafana", "kibana", "prometheus",
    "nagios", "cacti", "log", "logs", "elk", "sentry", "status",
    # 数据
    "db", "db1", "db2", "database", "mysql", "mariadb", "postgres", "pgsql",
    "oracle", "mssql", "sqlserver", "redis", "memcached", "mongo", "mongodb",
    "es", "elastic", "kafka", "rabbitmq", "zookeeper",
    # 静态资源 / CDN
    "cdn", "cdn1", "cdn2", "static", "static1", "assets", "asset", "img",
    "image", "images", "pic", "pics", "video", "media", "upload", "uploads",
    "file", "files", "download", "downloads", "doc", "docs", "document",
    # 业务
    "shop", "store", "mall", "pay", "payment", "order", "trade", "cart",
    "bbs", "forum", "blog", "news", "wiki", "help", "support", "about",
    "hr", "oa", "crm", "erp", "mes", "mis", "fin", "finance", "report",
    # DNS / 网络
    "ns", "ns1", "ns2", "ns3", "dns", "dns1", "dns2", "host", "server",
    "proxy", "nginx", "lb", "slb", "gw", "router", "firewall",
    # 备份 / 遗留（高危）
    "backup", "bak", "old", "oldwww", "new", "test1", "temp", "tmp",
    "archive", "sql", "data", "conf", "config", "env", "secret",
    # 其他常见
    "search", "job", "jobs", "edu", "train", "meeting", "im", "chat",
    "push", "notice", "msg", "sms", "map", "location", "ai", "cloud",
]


# 给界面用的状态标签
def status_of(r: dict) -> str:
    """把一条结果翻译成人话状态。"""
    if r.get("wildcard"):
        return "泛解析（可能不存在）"
    if r.get("dangling"):
        return "⚠ 悬空 CNAME"
    if r.get("ok"):
        return "存活"
    return "不存在"
