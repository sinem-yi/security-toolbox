"""
password_tool.py
功能 1：随机密码生成 + 密码强度检测
GUI：tkinter（你熟悉的）
依赖：无（仅用标准库 secrets / tkinter / string）

运行：python password_tool.py
"""
import secrets
import string
import tkinter as tk
from tkinter import ttk


# ============================================================
# 配置区
# ============================================================

# 4 种字符集
CHARSETS = {
    "digits":       string.digits,
    "letters":      string.ascii_letters,
    "alphanumeric": string.digits + string.ascii_letters,
    "all":          string.digits + string.ascii_letters + "!@#$%^&*()_+-=[]{}|;:,.<>?",
}

# 易混淆字符
AMBIGUOUS = "0OoIl1"

# 内置弱密码字典（top 50 常见 + 中文常见 + 生日）
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "121212", "654321", "superman",
    "admin", "root", "pass", "p@ssw0rd", "administrator",
    "login", "user", "test", "guest", "welcome",
    "admin123", "root123", "123qwe", "qwe123", "1qaz2wsx",
    "qq123456", "abc123456", "aa123456", "zxcvbnm", "asdfgh",
    # 中文相关
    "woaini", "5201314", "1314520", "woaini520", "520520",
    "iloveyou", "aaa123", "abc000",
    # 生日
    "19900101", "19890101", "20000101", "19910101", "19880101",
}

# 评分 → 等级 / 颜色
STRENGTH_LEVELS = [
    (5, "很强", "#3B6D11"),
    (4, "强",   "#1D9E75"),
    (3, "中",   "#BA7517"),
    (2, "弱",   "#D85A30"),
    (0, "极弱", "#A32D2D"),
]


# ============================================================
# 核心算法（纯函数，可单测）
# ============================================================

def generate_password(length: int = 16, charset: str = "all", exclude_ambiguous: bool = False) -> str:
    """用密码学随机（secrets）从字符池里抽 length 个字符"""
    if charset not in CHARSETS:
        raise ValueError("charset 必须是: digits / letters / alphanumeric / all")
    pool = CHARSETS[charset]
    if exclude_ambiguous:
        for ch in AMBIGUOUS:
            pool = pool.replace(ch, "")
    if not pool:
        raise ValueError("字符池为空，请放宽字符集选项")
    return "".join(secrets.choice(pool) for _ in range(length))


def check_strength(password: str) -> tuple:
    """返回 (score 0-5, level, color, [details])"""
    details = []
    score = 0

    # 维度 1：长度（>=20 额外加分，让满分 5 分可达）
    n = len(password)
    if n >= 20:
        score += 3; details.append(f"✓ 长度 {n}（>=20，优秀）")
    elif n >= 16:
        score += 2; details.append(f"✓ 长度 {n}（>=16，加分）")
    elif n >= 12:
        score += 1; details.append(f"• 长度 {n}（>=12，合格）")
    elif n >= 8:
        details.append(f"• 长度 {n}（>=8，偏短）")
    else:
        score -= 1; details.append(f"✗ 长度 {n}（<8，太短）")

    # 维度 2：字符种类
    has_digit  = any(c.isdigit()  for c in password)
    has_lower  = any(c.islower()  for c in password)
    has_upper  = any(c.isupper()  for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    variety = sum([has_digit, has_lower, has_upper, has_symbol])
    kinds = []
    if has_digit:  kinds.append("数字")
    if has_lower:  kinds.append("小写")
    if has_upper:  kinds.append("大写")
    if has_symbol: kinds.append("符号")
    if variety >= 3:
        score += 2; details.append(f"✓ 字符种类 {variety} 种（{'+'.join(kinds)}）")
    elif variety >= 2:
        score += 1; details.append(f"• 字符种类 {variety} 种（{'+'.join(kinds)}）")
    else:
        details.append(f"✗ 字符种类 {variety} 种（{'+'.join(kinds) if kinds else '无'}）")

    # 维度 3：弱密码字典（最致命）
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        details.append("✗ 在常见弱密码字典中（致命）")

    # 映射到等级
    level, color = "弱", "#A32D2D"
    for threshold, lvl, clr in STRENGTH_LEVELS:
        if score >= threshold:
            level, color = lvl, clr
            break
    return score, level, color, details


# ============================================================
# tkinter GUI
# ============================================================

class PasswordToolApp:
    def __init__(self, root):
        self.root = root
        root.title("密码工具 · 随机生成 + 强度检测")
        root.geometry("580x440")
        root.resizable(False, False)
        self._build()

    def _build(self):
        # 第 1 行：长度
        ttk.Label(self.root, text="密码长度:").grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.length_var = tk.IntVar(value=16)
        ttk.Spinbox(self.root, from_=4, to=64, textvariable=self.length_var, width=8).grid(row=0, column=1, sticky="w")

        # 第 2 行：字符集
        ttk.Label(self.root, text="字符集:").grid(row=1, column=0, padx=10, pady=4, sticky="w")
        self.charset_var = tk.StringVar(value="all")
        charset_frame = ttk.Frame(self.root)
        charset_frame.grid(row=1, column=1, columnspan=3, sticky="w")
        options = [("digits", "纯数字"), ("letters", "纯字母"),
                   ("alphanumeric", "数字+字母"), ("all", "数字+字母+符号")]
        for i, (key, label) in enumerate(options):
            ttk.Radiobutton(charset_frame, text=label, value=key, variable=self.charset_var).grid(row=0, column=i, padx=6)

        # 第 3 行：选项
        self.exclude_var = tk.BooleanVar()
        ttk.Checkbutton(self.root, text="排除易混淆字符 (0 / O / 1 / l / I)",
                        variable=self.exclude_var).grid(row=2, column=1, columnspan=3, pady=4, sticky="w")

        # 第 4 行：按钮
        btn_frame = ttk.Frame(self.root)
        btn_frame.grid(row=3, column=0, columnspan=4, pady=10)
        ttk.Button(btn_frame, text="生成密码",      command=self._on_generate, width=14).grid(row=0, column=0, padx=4)
        ttk.Button(btn_frame, text="复制到剪贴板",  command=self._on_copy,     width=14).grid(row=0, column=1, padx=4)
        ttk.Button(btn_frame, text="只检测强度",    command=self._on_check,    width=14).grid(row=0, column=2, padx=4)

        # 第 5 行：结果
        self.result_var = tk.StringVar()
        ttk.Entry(self.root, textvariable=self.result_var, font=("Consolas", 14), width=44)\
            .grid(row=4, column=0, columnspan=4, padx=10, pady=8)

        # 第 6 行：强度等级
        self.strength_var = tk.StringVar(value="点击「生成密码」开始")
        self.strength_label = ttk.Label(self.root, textvariable=self.strength_var,
                                         font=("Microsoft YaHei", 13, "bold"))
        self.strength_label.grid(row=5, column=0, columnspan=4, pady=4)

        # 第 7 行：详细评估
        self.details_text = tk.Text(self.root, height=8, width=64, state="disabled",
                                     font=("Consolas", 10))
        self.details_text.grid(row=6, column=0, columnspan=4, padx=10, pady=8)

    # ---- 事件 ----
    def _on_generate(self):
        try:
            pwd = generate_password(
                length=self.length_var.get(),
                charset=self.charset_var.get(),
                exclude_ambiguous=self.exclude_var.get(),
            )
        except Exception as e:
            self._show_error(str(e)); return
        self.result_var.set(pwd)
        self._show_strength(pwd)

    def _on_copy(self):
        pwd = self.result_var.get()
        if not pwd:
            self._show_error("请先生成一个密码"); return
        self.root.clipboard_clear()
        self.root.clipboard_append(pwd)
        self.strength_var.set(f"已复制到剪贴板 · {len(pwd)} 位")

    def _on_check(self):
        pwd = self.result_var.get()
        if not pwd:
            self._show_error("请先输入或生成一个密码"); return
        self._show_strength(pwd)

    # ---- 内部 ----
    def _show_strength(self, pwd):
        score, level, color, details = check_strength(pwd)
        self.strength_var.set(f"强度: {level}  ·  评分 {score} / 5")
        self.strength_label.configure(foreground=color)
        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        for line in details:
            self.details_text.insert("end", line + "\n")
        self.details_text.configure(state="disabled")

    def _show_error(self, msg):
        self.strength_var.set("⚠ " + msg)
        self.strength_label.configure(foreground="#A32D2D")


# ============================================================
# 入口
# ============================================================

def main():
    root = tk.Tk()
    PasswordToolApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()