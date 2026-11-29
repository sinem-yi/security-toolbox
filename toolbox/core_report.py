"""
toolbox/core_report.py
功能 13b：渗透测试报告生成器 —— 纯算法层（不依赖 GUI，可单独调用）

============================================================
为什么要有这个功能
============================================================
前面 12 个功能是"零件"：扫端口的扫端口、挖子域名的挖子域名，
每个都只在自己的页面里显示一张表。但真实渗透测试的终点不是"扫出来"，
而是**交付**——把散落各处的发现汇总成一份别人看得懂、能照着修的报告。

这个模块做的事：
    1. 提供一个全局注册表，各功能页面扫完把结果"登记"进来
    2. 汇总、分级、排序
    3. 渲染成一份 HTML 报告

============================================================
设计原则：不侵入已有功能
============================================================
已有页面**一行逻辑都不用改**，只需要两处极小的配合：

    1. 在 _build() 末尾加一句：   register("端口扫描", self.report_rows)
    2. 加一个约 5 行的方法：
           def report_rows(self):
               return [{"目标": ..., "发现": ..., "等级": ..., "说明": ...}, ...]

注册表是模块级的，页面懒加载（第一次点菜单才创建），
所以"没打开过的功能"不会出现在注册表里 —— 页面上会提示你先去跑一遍。

============================================================
报告结构（照着真实渗透报告的套路来）
============================================================
    一、概览        几个数字卡片：总共发现多少、高中低危各多少
    二、风险汇总    所有高危 + 中危排在最前面 —— 这是最该先修的
    三、分节明细    每个功能一节，保留完整上下文
    四、合规声明    免责 + 修复建议

============================================================
"""
import html
from datetime import datetime

# 等级从重到轻。等级文字要和页面里用的一致（高危/中危/低危/信息）
LEVELS = ["高危", "中危", "低危", "信息"]
LEVEL_ORDER = {lv: i for i, lv in enumerate(LEVELS)}
LEVEL_CLASS = {"高危": "high", "中危": "mid", "低危": "low", "信息": "info"}

# 一行结果建议包含的字段。缺了也不会崩，只是那一格显示 —
ROW_FIELDS = ["目标", "发现", "等级", "说明"]


# ============================================================
# 风险规则：端口
# 把"端口 -> 危险程度"的知识集中放在这里，页面层只管取用。
# ============================================================
PORT_RISK = {
    21:    ("高危", "FTP：账号密码明文传输，可被嗅探"),
    23:    ("高危", "Telnet：明文且无认证强度，危害极大"),
    445:   ("高危", "SMB：永恒之蓝一类漏洞的历史重灾区"),
    1433:  ("高危", "SQL Server：数据库不该直接暴露在网里"),
    1521:  ("高危", "Oracle：数据库不该直接暴露在网里"),
    2375:  ("高危", "Docker 远程 API：未授权等于把宿主机 root 交出去"),
    3306:  ("高危", "MySQL：数据库不该直接暴露在网里"),
    3389:  ("高危", "远程桌面：爆破和漏洞利用的头号目标"),
    5432:  ("高危", "PostgreSQL：数据库不该直接暴露在网里"),
    5900:  ("高危", "VNC：大量实例没有口令或用弱口令"),
    6379:  ("高危", "Redis：未授权可写入公钥直接拿到 shell"),
    9200:  ("高危", "Elasticsearch：未授权可读走全部数据"),
    11211: ("高危", "Memcached：可被利用做反射放大攻击"),
    27017: ("高危", "MongoDB：未授权可读走全部数据"),
    22:    ("中危", "SSH：端口本身正常，但弱口令会被爆破（见功能 11）"),
}

# 常见的管理后台 / 代理端口：不是漏洞，但值得人工确认一次
ADMIN_PORTS = {8000, 8008, 8080, 8443, 8880, 8888, 9080, 9090, 10000}


# ============================================================
# 注册表
# ============================================================
_registry = {}          # 功能名 -> 取数据的函数（provider）


def register(section: str, provider):
    """
    登记一个功能。provider 是一个无参函数，返回该功能的成果列表。
    同一个功能重复登记会覆盖（页面重建时可能出现）。
    """
    if not section or not callable(provider):
        return
    _registry[section] = provider


def unregister(section: str):
    _registry.pop(section, None)


def registered():
    """已登记的功能名列表（按登记顺序）。"""
    return list(_registry.keys())


def collect(sections=None):
    """
    取数据。sections 为 None 表示全部。

    返回 [(功能名, rows, 错误信息), ...]
    某个 provider 抛异常不会连累别人 —— 记下错误，继续收下一个。
    """
    out = []
    for name, fn in _registry.items():
        if sections is not None and name not in sections:
            continue
        err = ""
        try:
            rows = list(fn() or [])
        except Exception as e:
            rows, err = [], f"{type(e).__name__}: {e}"
        out.append((name, rows, err))
    return out


def summarize(collected):
    """
    汇总统计：
        total      总发现条数
        by_level   各等级条数
        targets    涉及的目标集合
        sections   有数据的功能数
    """
    total, by_level, targets, with_data = 0, {}, set(), 0
    for _, rows, _ in collected:
        if rows:
            with_data += 1
        for r in rows:
            total += 1
            lv = r.get("等级") or "信息"
            by_level[lv] = by_level.get(lv, 0) + 1
            t = r.get("目标")
            if t:
                targets.add(str(t))
    return {"total": total, "by_level": by_level,
            "targets": sorted(targets), "sections": with_data}


def _sort_key(row):
    return (LEVEL_ORDER.get(row.get("等级"), 99),
            str(row.get("目标", "")), str(row.get("发现", "")))


# ============================================================
# HTML 渲染
# ============================================================
CSS = """
body{font-family:"Microsoft YaHei","Segoe UI",sans-serif;max-width:1080px;
margin:0 auto;padding:34px 26px;color:#222;line-height:1.7;background:#fff}
h1{font-size:24px;margin:0 0 6px;font-weight:600}
h2{font-size:17px;margin:30px 0 10px;padding-bottom:6px;border-bottom:2px solid #ddd;font-weight:600}
h3{font-size:14px;margin:20px 0 6px;color:#444;font-weight:600}
.meta{color:#888;font-size:13px;margin-bottom:18px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0 6px}
.card{flex:1;min-width:112px;border:1px solid #e3e3df;border-radius:10px;
padding:14px 16px;background:#fafaf8}
.card .num{font-size:26px;font-weight:600;line-height:1.2}
.card .lbl{font-size:12px;color:#777;margin-top:2px}
.c-high .num{color:#A32D2D}
.c-mid .num{color:#BA7517}
.c-low .num{color:#185FA5}
.c-info .num{color:#5F5E5A}
table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0 6px}
th,td{border:1px solid #e3e3df;padding:7px 10px;text-align:left;vertical-align:top}
th{background:#f3f3f1;font-weight:600}
tr:nth-child(even) td{background:#fafaf8}
.tag{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;color:#fff;white-space:nowrap}
.t-high{background:#A32D2D}
.t-mid{background:#BA7517}
.t-low{background:#378ADD}
.t-info{background:#888780}
.empty{color:#888;font-size:13px;padding:6px 0}
.note{background:#F1EFE8;border-left:3px solid #888780;padding:10px 14px;font-size:13px;margin:12px 0}
.warn{background:#FCEBEB;border-left:3px solid #A32D2D;padding:12px 16px;font-size:13px;margin-top:26px}
code{background:#f2f2f0;padding:1px 5px;border-radius:3px;font-family:Consolas,monospace}
"""

DISCLAIMER = (
    "本报告由「Python 综合项目工具箱」自动生成，仅用于自有资产的安全自查与教学演示。"
    "所有扫描目标均为本机回环地址（127.0.0.1）或已明确授权的测试环境；"
    "报告中出现的账号、口令、密钥均为靶场伪造数据。"
    "未经授权对他人系统进行扫描、爆破、注入等行为违反《中华人民共和国刑法》"
    "第 285 条、第 286 条及相关法律法规，请勿用于任何非法用途。"
)


def _e(s):
    """HTML 转义（防注入 + 防特殊字符弄坏表格）。"""
    return html.escape("" if s is None else str(s), quote=True)


def _tag(level):
    key = LEVEL_CLASS.get(level, "info")
    return f'<span class="tag t-{key}">{_e(level)}</span>'


def _table(rows, show_target=True):
    cols = ROW_FIELDS if show_target else ROW_FIELDS[1:]
    head = "".join(f"<th>{_e(c)}</th>" for c in cols)
    body = []
    for r in rows:
        cells = []
        for c in cols:
            v = r.get(c, "—") or "—"
            cells.append(f"<td>{_tag(v)}</td>" if c == "等级"
                         else f"<td>{_e(v)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return (f"<table><thead><tr>{head}</tr></thead>"
            f"<tbody>{''.join(body)}</tbody></table>")


def render_html(collected, title="渗透测试报告", author="", note=""):
    """
    把 collect() 的结果渲染成一份完整的 HTML 报告（返回字符串）。
    """
    s = summarize(collected)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    L = [
        "<!DOCTYPE html>", '<html lang="zh-CN">', "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{_e(title)}</title>",
        f"<style>{CSS}</style>",
        "</head>", "<body>",
        f"<h1>{_e(title)}</h1>",
    ]

    # ---- 抬头信息 ----
    meta = [f"生成时间：{now}"]
    if author:
        meta.append(f"目标：{_e(author)}")
    meta.append(f"涉及功能：{s['sections']} 项")
    L.append(f'<div class="meta">{" · ".join(meta)}</div>')

    if s["targets"]:
        shown = "、".join(_e(t) for t in s["targets"][:12])
        more = f" 等 {len(s['targets'])} 个" if len(s["targets"]) > 12 else ""
        L.append(f'<div class="meta">本次涉及的目标：{shown}{more}</div>')

    # ---- 一、概览卡片 ----
    L.append("<h2>一、概览</h2>")
    cards = [(f"c-high", "高危", s["by_level"].get("高危", 0)),
             (f"c-mid", "中危", s["by_level"].get("中危", 0)),
             (f"c-low", "低危", s["by_level"].get("低危", 0)),
             (f"c-info", "信息", s["by_level"].get("信息", 0))]
    L.append('<div class="cards">')
    for cls, lbl, num in cards:
        L.append(f'<div class="card {cls}"><div class="num">{num}</div>'
                 f'<div class="lbl">{lbl}</div></div>')
    L.append(f'<div class="card"><div class="num">{s["total"]}</div>'
             f'<div class="lbl">发现总数</div></div>')
    L.append("</div>")

    if s["total"] == 0:
        L.append('<div class="empty">本次没有收集到任何结果 —— '
                 "先在左侧各功能里跑一遍扫描，再回来生成报告。</div>")

    if note:
        L.append(f'<div class="note">{_e(note)}</div>')

    # ---- 二、风险汇总（只列高危 + 中危，这是最该先看的）----
    L.append("<h2>二、风险汇总</h2>")
    focus = []
    for name, rows, _ in collected:
        for r in rows:
            if r.get("等级") in ("高危", "中危"):
                focus.append(dict(r, 来源=name))
    if focus:
        focus.sort(key=_sort_key)
        cols = ["来源"] + ROW_FIELDS
        head = "".join(f"<th>{_e(c)}</th>" for c in cols)
        body = []
        for r in focus:
            cells = []
            for c in cols:
                v = r.get(c, "—") or "—"
                cells.append(f"<td>{_tag(v)}</td>" if c == "等级"
                             else f"<td>{_e(v)}</td>")
            body.append("<tr>" + "".join(cells) + "</tr>")
        L.append(f"<table><thead><tr>{head}</tr></thead>"
                 f"<tbody>{''.join(body)}</tbody></table>")
    else:
        L.append('<div class="empty">没有高危 / 中危发现。</div>')

    # ---- 三、分节明细 ----
    L.append("<h2>三、分节明细</h2>")
    for name, rows, err in collected:
        L.append(f"<h3>{_e(name)}（{len(rows)} 条）</h3>")
        if err:
            L.append(f'<div class="empty">读取失败：{_e(err)}</div>')
        elif rows:
            ordered = sorted(rows, key=_sort_key)
            L.append(_table(ordered))
        else:
            L.append('<div class="empty">本节暂无数据（还没在这个功能里跑过扫描）。</div>')

    # ---- 四、合规声明 ----
    L.append("<h2>四、合规声明</h2>")
    L.append(f'<div class="warn">{_e(DISCLAIMER)}</div>')
    L.append("</body></html>")
    return "\n".join(L)


def save_html(text: str, path: str):
    """把报告写到磁盘（utf-8，Excel/浏览器都能直接打开）。"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
