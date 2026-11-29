"""
toolbox/core_whois.py
功能 7 的纯算法层：whois 查询
纯标准库 socket 实现（TCP 43 端口），不需要安装任何第三方包。

原理（课 7 · 被动信息收集）：
  whois 是互联网早期留下的"问答式"文本协议，跑在 TCP 43 端口：
    连上 → 发一个域名 + 回车 → 服务器回一段纯文本 → 断开。

  查询是**递归**的，因为"该问谁"本身也是要查的：
    ① 不知道这个后缀归谁管 → 先问 IANA(whois.iana.org) 拿权威服务器
    ② 问权威服务器 → 拿到注册商 + 注册/过期时间
    ③ 响应里若给了"注册商 whois 服务器" → 再问它拿注册人等详细信息
  本项目内置了常见后缀的服务器表（省掉第①步往返），查不到才回退问 IANA。
"""
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# 常见后缀 → 权威 whois 服务器
# 内置表是真实 whois 命令行工具的标准做法：省一次 IANA 往返，也避免 IANA 抽风
TLD_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.publicinterestregistry.org",
    "info": "whois.afilias.net",
    "biz": "whois.nic.biz",
    "cn": "whois.cnnic.cn",
    "com.cn": "whois.cnnic.cn",
    "net.cn": "whois.cnnic.cn",
    "org.cn": "whois.cnnic.cn",
    "edu.cn": "whois.cnnic.cn",
    "gov.cn": "whois.cnnic.cn",
    "io": "whois.nic.io",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "xyz": "whois.nic.xyz",
    "top": "whois.nic.top",
    "cc": "whois.nic.cc",
    "me": "whois.nic.me",
    "tv": "whois.nic.tv",
    "co": "whois.nic.co",
    "hk": "whois.hkirc.hk",
    "tw": "whois.twnic.net.tw",
    "jp": "whois.jprs.jp",
    "kr": "whois.kr",
}

IANA = "whois.iana.org"
DEFAULT_TIMEOUT = 8

# 中文字段名 → 各个 whois 服务器可能的英文写法
# 这是 whois 解析最难的地方：不同服务器字段名完全不同，只能靠别名表兼容
FIELD_ALIASES = {
    "域名":        ["domain name", "domain", "domainname"],
    "注册商":      ["registrar", "sponsoring registrar", "registrar name"],
    "注册商WHOIS": ["registrar whois server", "whois server"],
    "注册人组织":  ["registrant organization", "registrant organisation",
                   "organization", "org", "registrant"],
    "注册人国家":  ["registrant country", "registrant country/economy", "country"],
    "注册人省份":  ["registrant state/province", "state/province", "registrant province"],
    "注册人邮箱":  ["registrant contact email", "registrant email",
                   "registrant e-mail", "e-mail", "email"],
    "创建时间":    ["creation date", "created on", "created", "registered on",
                   "registration time", "registered", "domain registration date"],
    "更新时间":    ["updated date", "last updated", "last update", "changed",
                   "last modified", "updated"],
    "过期时间":    ["registry expiry date", "expiration date", "expiration time",
                   "expiry date", "paid-till", "expires", "expire", "registry expiry"],
    "DNS服务器":   ["name server", "nserver", "nameserver", "name servers"],
    "域名状态":    ["domain status", "status"],
}

# 这些字段在一封响应里会出现多行（多个 NS、多个状态），需要合并
MULTI_FIELDS = {"DNS服务器", "域名状态"}

# 详细信息里按这个顺序展示
DETAIL_FIELDS = ["域名", "注册商", "注册商WHOIS", "注册人组织", "注册人国家",
                 "注册人省份", "注册人邮箱", "创建时间", "更新时间",
                 "过期时间", "域名状态", "DNS服务器"]

# 服务器说"查不到"的各种写法（不同服务器措辞不一样）
NOT_FOUND_PAT = re.compile(
    r"no match for|no match\b|no data found|no entries found|no object found"
    r"|not found|domain unknown|nothing found|status:\s*free"
    r"|is available for registration|not registered|没有匹配|域名不存在",
    re.I)


# ---------------------------------------------------------------
# 输入清洗
# ---------------------------------------------------------------
def normalize_domain(text):
    """把用户随手填的东西洗成裸域名；洗不出来返回空串。

    能处理：https://www.Baidu.com/path 、WWW.baidu.com:443 、baidu.com
    """
    s = (text or "").strip().lower()
    s = re.sub(r"^[a-z]+://", "", s)       # 去掉协议头
    s = s.split("/")[0].split("?")[0]      # 去掉路径和参数
    s = s.split(":")[0]                    # 去掉端口
    s = s.strip(". ")
    if re.match(r"^\d+(\.\d+){3}$", s):    # 纯 IP 不是域名（查 IP 归属请用功能 6）
        return ""
    if s.startswith("www."):               # www 是子域名，whois 只登记主域名
        s = s[4:]
    if not re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
                    r"(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$", s):
        return ""
    return s


# ---------------------------------------------------------------
# 底层：socket 问一句、收一段
# ---------------------------------------------------------------
def whois_raw(server, query, timeout=DEFAULT_TIMEOUT):
    """连 whois 服务器的 43 端口，发一个查询，把响应全部收回来。"""
    s = socket.create_connection((server, 43), timeout=timeout)
    try:
        s.sendall((query + "\r\n").encode("utf-8"))
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    # 有些老服务器返回 latin-1，errors="ignore" 保证不会炸
    return buf.decode("utf-8", errors="ignore")


def tld_server_from_iana(tld, timeout=DEFAULT_TIMEOUT):
    """问 IANA 这个后缀该找谁（内置表里没有时才用这招）。"""
    try:
        txt = whois_raw(IANA, tld, timeout)
    except Exception:
        return None
    m = re.search(r"^\s*(?:whois|refer)\s*:\s*(\S+)", txt, re.M | re.I)
    return m.group(1).strip() if m else None


def pick_server(domain, timeout=DEFAULT_TIMEOUT):
    """挑一个权威 whois 服务器：先查内置表（含 com.cn 这种二级后缀），再回退 IANA。"""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])          # 先试 com.cn，再试 cn
        if cand in TLD_SERVERS:
            return TLD_SERVERS[cand]
    return tld_server_from_iana(parts[-1], timeout)


# ---------------------------------------------------------------
# 解析：纯文本 → 字典
# ---------------------------------------------------------------
def parse_whois(text):
    """从 whois 响应里按别名表抠字段。返回 {中文字段名: 值}。"""
    out = {}
    for cn, aliases in FIELD_ALIASES.items():
        vals = []
        for alias in aliases:
            # 关键：字段行可能有前导空格（Verisign 就是 "   Domain Name: X"），
            # 而且冒号前后空格数量不定，所以都要用 \s* 兼容
            esc = re.escape(alias).replace("\\ ", r"\s+")
            pat = rf"^\s*{esc}\s*[:：]\s*(.+?)\s*$"
            for m in re.finditer(pat, text, re.M | re.I):
                v = m.group(1).strip()
                if v and v not in vals:
                    vals.append(v)
            if vals:
                break          # 这个字段已经用某个别名抠到了，不再试后面的别名
        if not vals:
            continue
        out[cn] = " / ".join(vals[:4]) if cn in MULTI_FIELDS else vals[0]
    return out


def looks_not_found(text):
    return bool(NOT_FOUND_PAT.search(text or ""))


# ---------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------
def query_whois(domain, timeout=DEFAULT_TIMEOUT, deep=True):
    """查一个域名的 whois。统一返回 {"ok","domain","data","raw","error"}。"""
    d = normalize_domain(domain)
    if not d:
        return {"ok": False, "domain": str(domain).strip(),
                "error": "不是合法的域名（查 IP 归属请用功能 6）",
                "data": {}, "raw": ""}

    server = pick_server(d, timeout)
    if not server:
        return {"ok": False, "domain": d, "data": {}, "raw": "",
                "error": f"查不到 .{d.rsplit('.', 1)[-1]} 后缀对应的 whois 服务器"}

    try:
        raw1 = whois_raw(server, d, timeout)
    except Exception as ex:
        return {"ok": False, "domain": d, "data": {}, "raw": "",
                "error": f"连接 {server} 失败（{type(ex).__name__}）"}

    data = parse_whois(raw1)

    # CNNIC(.cn)特色：明说"这域名不归我管"，别当成查到了
    if re.search(r"out of this registry", raw1, re.I):
        return {"ok": False, "domain": d, "data": {}, "raw": raw1,
                "error": f"{server} 不管辖此域名（Out of this registry）"}

    # 没解析出域名、且服务器明说"查无此域" → 判定未注册
    if not data.get("域名") and looks_not_found(raw1):
        return {"ok": False, "domain": d, "data": {}, "raw": raw1,
                "error": "该域名未注册（服务器无此记录）"}

    raw2 = ""
    if deep:
        # 第二层：问注册商自己，能拿到注册人组织/国家等更细的信息
        rs = (data.get("注册商WHOIS") or "").strip()
        if rs and rs.lower() != server.lower():
            try:
                raw2 = whois_raw(rs, d, timeout)
                data.update(parse_whois(raw2))   # 注册商的信息更详细，覆盖前面
            except Exception:
                pass                              # 第二层失败无所谓，第一层够用了

    return {"ok": True, "domain": d, "data": data,
            "raw": raw1 + (("\n" + raw2) if raw2 else ""), "server": server}


# ---------------------------------------------------------------
# 批量：多线程 + 节流
# ---------------------------------------------------------------
_MIN_INTERVAL = 0.6          # whois 服务器也会限流，别问太急
_lock = threading.Lock()
_last = [0.0]


def _throttle():
    """保证两次查询之间至少间隔 _MIN_INTERVAL 秒（跨线程生效）。"""
    while True:
        with _lock:
            now = time.time()
            wait = _MIN_INTERVAL - (now - _last[0])
            if wait <= 0:
                _last[0] = now
                return
        time.sleep(wait)


def query_whois_many(domains, max_workers=3, timeout=DEFAULT_TIMEOUT,
                     stop_event=None, result_cb=None, progress_cb=None):
    """批量查询。result_cb(单条结果) / progress_cb(已完成, 总数)。"""
    results, done, total = [], 0, len(domains)

    def one(d):
        if stop_event and stop_event.is_set():
            return None
        _throttle()
        return query_whois(d, timeout=timeout)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = [ex.submit(one, d) for d in domains]
        for f in as_completed(futs):
            if stop_event and stop_event.is_set():
                break
            r = f.result()
            if r is None:
                continue
            results.append(r)
            done += 1
            if result_cb:
                result_cb(r)
            if progress_cb:
                progress_cb(done, total)
    return results
