"""
cap_get.py - 哈希橘猫 · 握手包捕获工具 主程序
GUI: Tkinter 暖橘色仪表盘风格（与哈希橘猫网站一致）
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import queue
import time
import os
import sys
import subprocess

from wifi_scanner import WifiScanner, NetworkInterface, AccessPoint
from handshake_captor import HandshakeCaptor, CaptureStatus
from pmkid_captor import PmidCaptor, PmkidStatus, PmkidEntry

# ──────────────────────────────
#  设计令牌 - 与网站 CSS 变量完全一致
# ──────────────────────────────

class T:
    """Design tokens matching style.css"""

    # 暖橘色系
    ORANGE_50  = "#FFF7ED"
    ORANGE_100 = "#FFEDD5"
    ORANGE_200 = "#FED7AA"
    ORANGE_300 = "#FDBA74"
    ORANGE_400 = "#FB923C"
    ORANGE_500 = "#F97316"
    ORANGE_600 = "#EA580C"
    ORANGE_700 = "#C2410C"

    # 深色仪表盘背景
    BG_ROOT    = "#0d0b09"
    BG_SURFACE = "#14110d"
    BG_CARD    = "#1a1612"
    BG_CARD_HV = "#221d17"
    BG_INPUT   = "#1e1914"
    BG_PANEL   = "#110f0c"
    BG_TOOLBAR = "#181410"

    # 边框
    BORDER       = "#2a241c"
    BORDER_LIGHT = "#352e24"
    BORDER_ACC   = "rgba(245, 158, 11, 0.3)"

    # 文字
    TEXT_PRI = "#ede4d8"
    TEXT_SEC = "#b8a58c"
    TEXT_MUT = "#6b5d4a"
    TEXT_ACC = "#FBBF24"

    # 功能色
    ACCENT  = "#F59E0B"
    SUCCESS = "#34D399"
    WARNING = "#FBBF24"
    ERROR   = "#F87171"
    INFO    = "#60A5FA"

    # Tkinter 可用颜色（不能有 rgba）
    BG         = "#0d0b09"
    BG2        = "#14110d"
    BG3        = "#1a1612"
    BG4        = "#221d17"
    BG5        = "#181410"
    BORDER_HEX = "#2a241c"
    BORDER2    = "#352e24"
    ACCENT_HEX = "#F59E0B"
    GOLD       = "#FBBF24"
    GREEN      = "#34D399"
    RED        = "#F87171"
    BLUE       = "#60A5FA"
    ORANGE_DIM = "#D97706"


APP_TITLE = "哈希橘猫 · 握手包捕获工具"
APP_VERSION = "v1.0.0"
WINDOW_W = 1240
WINDOW_H = 720

# ──────────────────────────────
#  工具函数
# ──────────────────────────────

def open_folder(path: str):
    if not path or not os.path.exists(path):
        return
    try:
        if sys.platform == "win32":
            os.startfile(os.path.dirname(path))
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(path)])
    except Exception:
        pass


# ──────────────────────────────
#  自定义 Tk 组件
# ──────────────────────────────

class CatButton(tk.Frame):
    """橘猫风格按钮 - 暖橘色 + 圆角边框（用 highlightthickness 实现边框）"""

    def __init__(self, parent, text="", command=None, width=None, height=None,
                 accent=False, danger=False, small=False, **kw):
        bg_parent = kw.pop("parent_bg", T.BG_PANEL)
        super().__init__(parent, bg=bg_parent, **kw)
        self.text = text
        self.command = command
        self.accent = accent
        self.danger = danger
        self.small = small
        self._hover = False
        self._disabled = False
        self._bg_parent = bg_parent

        pady = 4 if small else 6
        font_size = 9 if small else 10
        # 用 Label 的 highlight 实现边框
        self._lbl = tk.Label(self, text=text,
                             font=("Microsoft YaHei", font_size, "bold" if accent or danger else "normal"),
                             padx=14 if not small else 10,
                             pady=pady,
                             cursor="hand2",
                             bg=bg_parent,
                             fg=T.TEXT_SEC,
                             highlightthickness=1,
                             highlightbackground=T.BORDER_HEX)
        self._lbl.pack(padx=0, pady=0)
        self._lbl.bind("<Enter>", self._on_enter)
        self._lbl.bind("<Leave>", self._on_leave)
        self._lbl.bind("<Button-1>", self._on_click)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self._apply_style()

    def _apply_style(self):
        if self._disabled:
            fg = T.TEXT_MUT
            bg = T.BG_PANEL
            bd = T.BORDER_HEX
        elif self.danger:
            fg = T.RED
            bg = T.BG3 if not self._hover else T.BG4
            bd = T.RED
        elif self.accent:
            fg = T.GOLD
            bg = T.BG3 if not self._hover else T.BG4
            bd = T.GOLD if self._hover else T.BORDER2
        else:
            fg = T.TEXT_SEC if not self._hover else T.TEXT_PRI
            bg = T.BG_PANEL if not self._hover else T.BG3
            bd = T.BORDER2 if self._hover else T.BORDER_HEX
        self._lbl.config(fg=fg, bg=bg, highlightbackground=bd)

    def _on_enter(self, e):
        self._hover = True
        self._apply_style()

    def _on_leave(self, e):
        self._hover = False
        self._apply_style()

    def _on_click(self, e):
        if self.command:
            self.command()

    def set_text(self, text):
        self.text = text
        self._lbl.config(text=text)

    def config(self, **kw):
        """支持 state='disabled' 等标准配置"""
        if "state" in kw:
            if kw["state"] == "disabled":
                self._disabled = True
                self._lbl.config(cursor="arrow")
            else:
                self._disabled = False
                self._lbl.config(cursor="hand2")
            self._apply_style()
            del kw["state"]
        if "bg" in kw:
            self._bg_parent = kw["bg"]
            super().config(bg=kw["bg"])
            self._lbl.config(bg=kw["bg"])
            del kw["bg"]
        if kw:
            super().config(**kw)


class SectionHeader(tk.Frame):
    """面板标题栏 - 带图标 + 文字 + 角标"""

    def __init__(self, parent, icon="◉", title="标题", badge="", height=34, **kw):
        super().__init__(parent, bg=T.BG2, height=height, **kw)
        self.pack_propagate(False)

        # 图标用 ASCII/Unicode 几何符号 + 暖橘色，避免 emoji 字体问题
        tk.Label(self, text=icon, font=("Consolas", 12, "bold"),
                 bg=T.BG2, fg=T.GOLD).pack(side="left", padx=(10, 4), pady=8)
        tk.Label(self, text=title, font=("Microsoft YaHei", 10, "bold"),
                 bg=T.BG2, fg=T.TEXT_PRI).pack(side="left", pady=8)
        self.badge_lbl = tk.Label(self, text=badge, font=("Consolas", 8),
                                  bg=T.BG3, fg=T.TEXT_MUT, padx=8)
        if badge:
            self.badge_lbl.pack(side="right", padx=10, pady=8)

    def set_badge(self, text):
        self.badge_lbl.config(text=text)


# ──────────────────────────────
#  日志面板
# ──────────────────────────────

class LogPanel(tk.Frame):

    MAX_LINES = 400

    def __init__(self, parent, **kw):
        super().__init__(parent, bg=T.BG_PANEL, **kw)
        self._build()

    def _build(self):
        hdr = SectionHeader(self, icon="≡", title="运行日志")
        hdr.pack(fill="x")

        self.text = tk.Text(self, wrap="word", state="disabled",
                            bg=T.BG_ROOT, fg=T.TEXT_SEC,
                            font=("Consolas", 8), relief="flat",
                            borderwidth=0, padx=8, pady=6,
                            insertbackground=T.ACCENT_HEX)
        self.text.pack(fill="both", expand=True)

        self.text.tag_config("accent", foreground=T.GOLD)
        self.text.tag_config("success", foreground=T.GREEN)
        self.text.tag_config("warning", foreground=T.WARNING)
        self.text.tag_config("danger", foreground=T.RED)
        self.text.tag_config("info", foreground=T.BLUE)
        self.text.tag_config("dim", foreground=T.TEXT_MUT)

        # 底部按钮
        bar = tk.Frame(self, bg=T.BG_PANEL)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        CatButton(bar, text="清空", command=self.clear, small=True, parent_bg=T.BG_PANEL).pack(side="left", padx=2)
        CatButton(bar, text="导出", command=self.export, small=True, parent_bg=T.BG_PANEL).pack(side="left", padx=2)

    def log(self, msg: str, tag: str = ""):
        # 过滤 emoji（Consolas 字体无法渲染会显示黑块）
        msg = self._strip_emoji(msg)
        self.text.configure(state="normal")
        ts = time.strftime("[%H:%M:%S] ")
        self.text.insert("end", ts, "dim")
        self.text.insert("end", msg + "\n", tag if tag else "")
        self.text.see("end")
        self.text.configure(state="disabled")

        lines = int(self.text.index("end-1c").split(".")[0])
        if lines > self.MAX_LINES:
            self.text.delete("1.0", f"{lines - self.MAX_LINES}.0")

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    @staticmethod
    def _strip_emoji(msg: str) -> str:
        """过滤 emoji 字符（Consolas 字体无法渲染），替换为 ASCII 等价物"""
        replacements = {
            "✅": "[OK]", "❌": "[X]", "🎉": "[!]", "🚀": "[*]",
            "📡": "[*]", "🐱": "", "📋": "[*]", "🔍": "",
            "📶": "[*]", "🔄": "[*]", "⏹": "[X]", "⏳": "...",
            "🎯": "[>]", "📂": "[*]", "🐾": "",
        }
        for k, v in replacements.items():
            msg = msg.replace(k, v)
        return msg

    def export(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text", "*.txt")],
            initialfile=f"cap_log_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.text.get("1.0", "end-1c"))
            self.log(f"日志已导出: {path}", "success")


# ──────────────────────────────
#  网卡面板
# ──────────────────────────────

class IfacePanel(tk.Frame):

    def __init__(self, parent, scanner: WifiScanner, log: LogPanel, **kw):
        super().__init__(parent, bg=T.BG_PANEL, **kw)
        self.scanner = scanner
        self.log = log
        self._sel = ""
        self._mon = ""
        self._on_change = None
        self._build()

    def set_callback(self, cb):
        self._on_change = cb

    @property
    def mon_iface(self) -> str:
        return self._mon or self._sel

    def _build(self):
        hdr = SectionHeader(self, icon="◎", title="无线网卡")
        hdr.pack(fill="x")

        # 列表
        self._list = tk.Listbox(self, bg=T.BG3, fg=T.TEXT_SEC,
                                font=("Consolas", 9), relief="flat",
                                borderwidth=0, highlightthickness=0,
                                selectbackground=T.ORANGE_DIM,
                                selectforeground=T.BG,
                                activestyle="none")
        self._list.pack(fill="both", expand=True, padx=8, pady=4)
        self._list.bind("<<ListboxSelect>>", self._on_sel)

        # 按钮区
        bar = tk.Frame(self, bg=T.BG_PANEL)
        bar.pack(fill="x", padx=8, pady=(0, 8))

        self._btn_refresh = CatButton(bar, text="⟳ 刷新网卡", command=self._refresh,
                                      parent_bg=T.BG_PANEL)
        self._btn_refresh.pack(fill="x", pady=2, ipady=2)

        self._btn_mon = CatButton(bar, text="▶ 开启监听模式", command=self._toggle_mon,
                                  parent_bg=T.BG_PANEL, accent=True)
        self._btn_mon.pack(fill="x", pady=2, ipady=2)

        self._lbl_status = tk.Label(self, text="未选择网卡", font=("Microsoft YaHei", 8),
                                    bg=T.BG_PANEL, fg=T.TEXT_MUT, anchor="w")
        self._lbl_status.pack(fill="x", padx=8, pady=(0, 8))

    def _refresh(self):
        self._list.delete(0, "end")
        self.log.log("正在检测无线网卡...", "info")

        def worker():
            ifaces = self.scanner.detect_interfaces()
            self.after(0, lambda: self._update_list(ifaces))

        threading.Thread(target=worker, daemon=True).start()

    def _update_list(self, ifaces: list):
        self._list.delete(0, "end")
        for i in ifaces:
            icon = "🔍" if i.is_monitor else "📶"
            text = f"{icon} {i.name} [{i.mode.upper()}]"
            if i.chipset:
                text += f"  {i.chipset}"
            self._list.insert("end", text)
        self._lbl_status.config(
            text=f"发现 {len(ifaces)} 个网卡" if ifaces else "未检测到网卡"
        )

    def _on_sel(self, e):
        sel = self._list.curselection()
        if not sel:
            return
        parts = self._list.get(sel[0]).split()
        if len(parts) >= 2:
            self._sel = parts[1]
            self._lbl_status.config(text=f"已选择: {self._sel}")
            self.log.log(f"选中网卡: {self._sel}", "info")
            if self._on_change:
                self._on_change(self._sel)

    def _toggle_mon(self):
        if not self._sel:
            messagebox.showwarning("提示", "请先选择一个网卡")
            return

        if self._mon:
            self._btn_mon.set_text("▶ 开启监听模式")
            self.log.log(f"正在恢复 {self._mon}...", "info")

            def worker():
                self.scanner.disable_monitor_mode(self._mon)
                self.after(0, lambda: setattr(self, "_mon", ""))
                self.after(0, self._refresh)

            threading.Thread(target=worker, daemon=True).start()
        else:
            self._btn_mon.set_text("... 切换中")
            self.log.log(f"正在将 {self._sel} 切换为监听模式...", "info")

            def worker():
                ok, msg = self.scanner.enable_monitor_mode(self._sel)
                self.after(0, lambda: self._mon_result(ok, msg))

            threading.Thread(target=worker, daemon=True).start()

    def _mon_result(self, ok, msg):
        if ok:
            self._mon = msg
            self._btn_mon.set_text("◆ 恢复管理模式")
            self._lbl_status.config(text=f"监听: {msg}")
            self.log.log(f"[OK] 监听模式: {msg}", "success")
        else:
            self._btn_mon.set_text("▶ 开启监听模式")
            self.log.log(f"❌ 切换失败: {msg}", "danger")
        self._refresh()


# ──────────────────────────────
#  扫描 & 捕获面板
# ──────────────────────────────

class CapturePanel(tk.Frame):

    def __init__(self, parent, scanner: WifiScanner, log: LogPanel,
                 iface_panel: IfacePanel, **kw):
        super().__init__(parent, bg=T.BG, **kw)
        self.scanner = scanner
        self.log = log
        self.iface = iface_panel

        self.hcap = HandshakeCaptor(log_callback=lambda m: self.after(0, lambda: log.log(m)))
        self.pcap = PmidCaptor(log_callback=lambda m: self.after(0, lambda: log.log(m)))

        self._aps = []
        self._scanning = False
        self._capturing = False
        self._mode = tk.StringVar(value="passive")
        self._sel_bssid = ""
        self._sel_ssid = ""
        self._sel_ch = 0

        self._build()
        self._bind()

    def _bind(self):
        self.scanner.on_ap_update = self._on_ap_update
        self.hcap.on_status_change = self._on_hs_status
        self.pcap.on_status_change = self._on_pm_status

    # ── UI ──

    def _build(self):
        # ── AP 扫描区 ──
        scan = tk.LabelFrame(self, text="  ◎  周边 Wi-Fi 扫描  ", font=("Microsoft YaHei", 10, "bold"),
                             bg=T.BG2, fg=T.GOLD, relief="flat", borderwidth=1,
                             padx=10, pady=10)
        scan.pack(fill="both", expand=True, padx=10, pady=(10, 5))

        # 控制栏
        ctrl = tk.Frame(scan, bg=T.BG2)
        ctrl.pack(fill="x", pady=(0, 8))

        self._btn_scan = CatButton(ctrl, text="◉ 开始扫描", command=self._toggle_scan,
                                   parent_bg=T.BG2)
        self._btn_scan.pack(side="left", padx=2)

        tk.Label(ctrl, text="信道:", font=("Microsoft YaHei", 8),
                 bg=T.BG2, fg=T.TEXT_MUT).pack(side="left", padx=(12, 4))
        self._ch_var = tk.StringVar(value="全部")
        ch_combo = ttk.Combobox(ctrl, textvariable=self._ch_var,
                                values=["全部"] + [str(i) for i in range(1, 15)],
                                width=6, state="readonly")
        ch_combo.pack(side="left", padx=2)

        self._cnt_lbl = tk.Label(ctrl, text="发现: 0 个 AP", font=("Consolas", 8),
                                 bg=T.BG2, fg=T.TEXT_MUT)
        self._cnt_lbl.pack(side="right", padx=4)

        # AP Treeview
        tree_frame = tk.Frame(scan, bg=T.BG2)
        tree_frame.pack(fill="both", expand=True)

        cols = ("ssid", "bssid", "channel", "signal", "enc", "clients")
        self._tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                  selectmode="browse", height=6)
        for c, label, w in [
            ("ssid", "SSID", 180), ("bssid", "BSSID", 150),
            ("channel", "信道", 50), ("signal", "信号", 70),
            ("enc", "加密", 70), ("clients", "客户端", 60)
        ]:
            self._tree.heading(c, text=label)
            self._tree.column(c, width=w, minwidth=40,
                              anchor="center" if c != "ssid" and c != "bssid" else "w")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                        background=T.BG3, foreground=T.TEXT_SEC,
                        fieldbackground=T.BG3, font=("Consolas", 9), rowheight=26)
        style.configure("Treeview.Heading",
                        background=T.BG2, foreground=T.GOLD,
                        font=("Microsoft YaHei", 8, "bold"), relief="flat")
        style.map("Treeview",
                  background=[("selected", T.ORANGE_DIM)],
                  foreground=[("selected", T.BG)])

        self._tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(tree_frame, command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._tree.bind("<Double-1>", self._on_dbl_click)

        # ── 捕获控制区 ──
        cap = tk.LabelFrame(self, text="  ▸  捕获控制  ", font=("Microsoft YaHei", 10, "bold"),
                            bg=T.BG2, fg=T.GOLD, relief="flat", borderwidth=1,
                            padx=10, pady=10)
        cap.pack(fill="x", padx=10, pady=(5, 10))

        # 目标
        tgt = tk.Frame(cap, bg=T.BG2)
        tgt.pack(fill="x", pady=(0, 6))
        tk.Label(tgt, text="目标:", font=("Microsoft YaHei", 8),
                 bg=T.BG2, fg=T.TEXT_MUT).pack(side="left")
        self._tgt_lbl = tk.Label(tgt, text="未选择 (双击 AP 列表选择目标)",
                                 font=("Microsoft YaHei", 9), bg=T.BG2, fg=T.TEXT_SEC, anchor="w")
        self._tgt_lbl.pack(side="left", padx=6, fill="x", expand=True)

        # 模式选择
        mf = tk.Frame(cap, bg=T.BG2)
        mf.pack(fill="x", pady=(0, 6))
        tk.Label(mf, text="模式:", font=("Microsoft YaHei", 8),
                 bg=T.BG2, fg=T.TEXT_MUT).pack(side="left")

        modes = [
            ("被动监听 (等待客户端连接)", "passive"),
            ("PMKID 捕获 (无需客户端)", "pmkid"),
            ("主动 Deauth (强制重连)", "deauth"),
        ]
        for txt, val in modes:
            rb = tk.Radiobutton(mf, text=txt, variable=self._mode, value=val,
                                font=("Microsoft YaHei", 8), bg=T.BG2, fg=T.TEXT_SEC,
                                selectcolor=T.BG3,
                                activebackground=T.BG2, activeforeground=T.GOLD)
            rb.pack(side="left", padx=(10, 0))

        # 操作栏
        af = tk.Frame(cap, bg=T.BG2)
        af.pack(fill="x", pady=(4, 0))

        self._btn_cap = CatButton(af, text="▶ 开始捕获", command=self._toggle_cap,
                                  parent_bg=T.BG2, accent=True)
        self._btn_cap.pack(side="left", padx=2)

        self._btn_stop = CatButton(af, text="■ 停止", command=self._stop,
                                   parent_bg=T.BG2, danger=True)
        self._btn_stop.pack(side="left", padx=2)
        self._btn_stop.config(state="disabled")

        self._progress = ttk.Progressbar(af, mode="indeterminate", length=120)
        self._progress.pack(side="left", padx=(12, 6))

        self._status_lbl = tk.Label(af, text="就绪", font=("Microsoft YaHei", 8),
                                    bg=T.BG2, fg=T.TEXT_MUT)
        self._status_lbl.pack(side="left", padx=6)

        # 结果栏
        self._result_bar = tk.Frame(cap, bg=T.BG2)

    # ── 扫描 ──

    def _toggle_scan(self):
        if self._scanning:
            self.scanner.stop_scan()
            self._scanning = False
            self._btn_scan.set_text("◉ 开始扫描")
            self.log.log("扫描已停止", "info")
        else:
            iface = self.iface.mon_iface
            if not iface:
                messagebox.showwarning("提示", "请先在左侧选择网卡并开启监听模式")
                return
            ch = None
            if self._ch_var.get() != "全部":
                try:
                    ch = int(self._ch_var.get())
                except ValueError:
                    pass
            self.scanner.start_scan(iface, ch)
            self._scanning = True
            self._btn_scan.set_text("■ 停止扫描")
            self.log.log(f"开始扫描 (网卡: {iface})...", "info")

    def _on_ap_update(self, aps: list):
        self._aps = sorted(aps, key=lambda a: a.signal, reverse=True) if aps else []
        self.after(0, self._refresh_tree)

    def _refresh_tree(self):
        sel_bssid = None
        sel = self._tree.selection()
        if sel:
            vals = self._tree.item(sel[0])["values"]
            if len(vals) > 1:
                sel_bssid = vals[1]

        self._tree.delete(*self._tree.get_children())
        for ap in self._aps[:60]:
            bar = self._sig_bar(ap.signal)
            iid = self._tree.insert("", "end", values=(
                ap.ssid, ap.bssid, str(ap.channel), bar,
                ap.encryption, str(ap.clients)
            ))
            if ap.bssid == sel_bssid:
                self._tree.selection_set(iid)

            tag = "s" if ap.signal > -50 else ("m" if ap.signal > -70 else "w")
            self._tree.tag_configure("s", foreground=T.GREEN)
            self._tree.tag_configure("m", foreground=T.WARNING)
            self._tree.tag_configure("w", foreground=T.RED)
            self._tree.item(iid, tags=(tag,))

        self._cnt_lbl.config(text=f"发现: {len(self._aps)} 个 AP")

    def _sig_bar(self, dbm):
        if dbm > -50:
            return f"▉▉▉▉▉ {dbm}"
        if dbm > -60:
            return f"▉▉▉▉ {dbm}"
        if dbm > -70:
            return f"▉▉▉ {dbm}"
        if dbm > -80:
            return f"▉▉ {dbm}"
        return f"▉ {dbm}"

    def _on_dbl_click(self, e):
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0])["values"]
        if len(vals) >= 3:
            ssid, bssid, ch = vals[0], vals[1], vals[2]
            self._sel_ssid = ssid
            self._sel_bssid = bssid
            self._sel_ch = int(ch) if ch.isdigit() else 0
            self._tgt_lbl.config(text=f"{ssid}  ({bssid})  CH:{ch}")
            self.log.log(f"选定目标: {ssid} ({bssid}) 信道 {ch}", "accent")

    # ── 捕获 ──

    def _toggle_cap(self):
        if self._capturing:
            self._stop()
        else:
            self._start()

    def _start(self):
        if not self._sel_bssid:
            messagebox.showwarning("提示", "请先双击 AP 列表选择目标")
            return
        iface = self.iface.mon_iface
        if not iface:
            messagebox.showwarning("提示", "请先选择网卡并开启监听模式")
            return

        self._capturing = True
        self._btn_cap.config(state="disabled")
        self._btn_stop.config(state="normal")
        self._progress.start(10)
        self._status_lbl.config(text="正在捕获...", fg=T.WARNING)

        mode = self._mode.get()
        if mode == "pmkid":
            self.log.log(f"开始 PMKID 捕获...", "info")
            threading.Thread(target=self._pm_thread, args=(iface,), daemon=True).start()
        elif mode == "deauth":
            self.log.log(f"开始 Deauth 捕获: {self._sel_ssid}", "warning")
            threading.Thread(target=self._deauth_thread, args=(iface,), daemon=True).start()
        else:
            self.log.log(f"开始被动监听: {self._sel_ssid}", "info")
            threading.Thread(target=self._passive_thread, args=(iface,), daemon=True).start()

    def _passive_thread(self, iface):
        self.hcap.start_passive_capture(iface, self._sel_bssid, self._sel_ch,
                                        self._sel_ssid, timeout=120)

    def _deauth_thread(self, iface):
        self.hcap.start_deauth_capture(iface, self._sel_bssid, self._sel_ch,
                                       self._sel_ssid, deauth_count=10, timeout=60)

    def _pm_thread(self, iface):
        ch = self._sel_ch if self._sel_ch else None
        bssid = self._sel_bssid if self._sel_bssid else None
        if not self.pcap.start_hcxdump_capture(iface, channel=ch,
                                               bssid_filter=bssid, duration=120):
            self.log.log("hcxdumptool 不可用，回退 airodump-ng", "warning")
            self.pcap.start_airodump_pmkid(iface, channel=ch,
                                           bssid_filter=bssid, duration=120)

    def _stop(self):
        self.hcap.stop()
        self.pcap.stop()
        self._reset_ui()
        self.log.log("捕获已手动停止", "info")

    def _reset_ui(self):
        self._capturing = False
        self._btn_cap.config(state="normal")
        self._btn_stop.config(state="disabled")
        self._progress.stop()
        self._status_lbl.config(text="就绪", fg=T.TEXT_MUT)

    # ── 状态回调 ──

    def _on_hs_status(self, status: CaptureStatus, detail: str):
        self.after(0, lambda: self._handle_status(status.value, detail, "hs"))

    def _on_pm_status(self, status: PmkidStatus, detail: str):
        self.after(0, lambda: self._handle_status(status.value, detail, "pm"))

    def _handle_status(self, s: str, detail: str, mode: str):
        if s == "success":
            self._status_lbl.config(text="✅ 捕获成功!", fg=T.GREEN)
            self._reset_ui()
            if mode == "hs":
                f = self.hcap.get_capture_file()
                self._show_result(f)
            else:
                r = self.pcap.get_result()
                self._show_result(r.output_file or r.hashcat_file, r.pmkid_count)
        elif s in ("failed", "stopped"):
            self._status_lbl.config(text=detail, fg=T.RED)
            self._reset_ui()
        elif s == "handshake":
            self._status_lbl.config(text="🎉 检测到握手包!", fg=T.GOLD)
        elif s == "pmkid_found":
            self._status_lbl.config(text="🎉 发现 PMKID!", fg=T.GOLD)
        else:
            self._status_lbl.config(text=detail, fg=T.TEXT_SEC)

    def _show_result(self, path, count=0):
        self._result_bar.pack_forget()
        for w in self._result_bar.winfo_children():
            w.destroy()

        self._result_bar.pack(fill="x", pady=(8, 0))
        if path and os.path.exists(path):
            kb = os.path.getsize(path) / 1024
            name = os.path.basename(path)
            txt = f"📦 {name} ({kb:.1f} KB)"
            if count:
                txt += f"  [{count} PMKIDs]"
            tk.Label(self._result_bar, text=txt, font=("Consolas", 9),
                     bg=T.BG2, fg=T.GREEN).pack(side="left")
            CatButton(self._result_bar, text="⌂ 打开", command=lambda: open_folder(path),
                      small=True, parent_bg=T.BG2).pack(side="right", padx=4)
            self.log.log(f"结果文件: {path}", "success")
        else:
            tk.Label(self._result_bar, text="捕获完成，未生成文件",
                     font=("Microsoft YaHei", 9), bg=T.BG2, fg=T.TEXT_MUT).pack(side="left")


# ──────────────────────────────
#  主应用
# ──────────────────────────────

class App:

    def __init__(self):
        self.root = tk.Tk()
        self.root.title(APP_TITLE)
        self.root.geometry(f"{WINDOW_W}x{WINDOW_H}")
        self.root.configure(bg=T.BG)
        self.root.minsize(900, 600)
        self._center()

        self._queue = queue.Queue()
        self.scanner = WifiScanner(log_callback=lambda m: self._queue.put(("log", m)))
        self.log_panel: LogPanel | None = None
        self.iface_panel: IfacePanel | None = None
        self.cap_panel: CapturePanel | None = None

        self._build()
        self._poll()
        self.root.after(500, self._auto)

    def _center(self):
        self.root.update_idletasks()
        w, h = self.root.winfo_width(), self.root.winfo_height()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.geometry(f"+{(sw - w) // 2}+{(sh - h) // 2}")

    def _build(self):
        # ── 顶部栏 ──
        top = tk.Frame(self.root, bg=T.BG_TOOLBAR, height=48)
        top.pack(fill="x")
        top.pack_propagate(False)

        # 品牌
        brand = tk.Frame(top, bg=T.BG_TOOLBAR)
        brand.pack(side="left", padx=14)

        # 品牌 Logo - 用字符徽章替代 emoji，避免字体问题
        logo_frame = tk.Frame(brand, bg=T.BG3, width=32, height=32)
        logo_frame.pack(side="left", padx=(0, 8))
        logo_frame.pack_propagate(False)
        tk.Label(logo_frame, text="H", font=("Consolas", 18, "bold"),
                 bg=T.BG3, fg=T.GOLD).pack(expand=True)
        tk.Label(brand, text="哈希橘猫 · 握手包捕获工具",
                 font=("Microsoft YaHei", 12, "bold"),
                 bg=T.BG_TOOLBAR, fg=T.GOLD).pack(side="left")
        tk.Label(brand, text=APP_VERSION, font=("Consolas", 8),
                 bg=T.BG3, fg=T.TEXT_MUT, padx=6).pack(side="left", padx=8)

        # 右侧提示
        tk.Label(top, text="需安装: aircrack-ng / hcxtools / Npcap",
                 font=("Consolas", 8), bg=T.BG_TOOLBAR, fg=T.TEXT_MUT).pack(side="right", padx=14)

        # ── 主内容 ──
        main = tk.Frame(self.root, bg=T.BG)
        main.pack(fill="both", expand=True)

        # 左栏
        left = tk.Frame(main, bg=T.BG_PANEL, width=240)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)

        # 右栏（日志）
        right = tk.Frame(main, bg=T.BG_PANEL, width=300)
        right.pack(side="right", fill="y")
        right.pack_propagate(False)
        self.log_panel = LogPanel(right)
        self.log_panel.pack(fill="both", expand=True)

        # 网卡面板
        self.iface_panel = IfacePanel(left, self.scanner, self.log_panel)
        self.iface_panel.pack(fill="both", expand=True)

        # 中栏
        center = tk.Frame(main, bg=T.BG)
        center.pack(side="left", fill="both", expand=True)
        self.cap_panel = CapturePanel(center, self.scanner, self.log_panel, self.iface_panel)
        self.cap_panel.pack(fill="both", expand=True)

        # ── 底部状态栏 ──
        bar = tk.Frame(self.root, bg=T.BG_TOOLBAR, height=22)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)
        tk.Label(bar, text="💡 双击 AP 列表选择目标 → 选择捕获模式 → 点击开始捕获",
                 font=("Microsoft YaHei", 8), bg=T.BG_TOOLBAR, fg=T.TEXT_MUT).pack(
                     side="left", padx=12, pady=2)

    def _auto(self):
        self.iface_panel._refresh()
        self.log_panel.log("🚀 哈希橘猫 · 握手包捕获工具 已启动", "accent")
        self.log_panel.log("需要: 无线网卡 + Npcap 驱动 + aircrack-ng 套件", "info")

    def _poll(self):
        try:
            while True:
                t, d = self._queue.get_nowait()
                if t == "log" and self.log_panel:
                    self.log_panel.log(d)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    App().run()
