"""
pmkid_captor.py - PMKID 捕获模块
PMKID 是 AP 在 EAPOL 帧中携带的密钥标识符，无需客户端连接即可获取
依赖: hcxdumptool / hcxpcapngtool (hashcat-utils)

原理:
  PMKID = HMAC-SHA1(PMK, "PMK Name" + BSSID + STA_MAC)
  AP 在关联响应帧中会携带 PMKID，无需 4-way handshake
  只需网卡处于 Monitor 模式即可被动收集
"""

import subprocess
import threading
import time
import os
import sys
import re
import glob
from typing import Optional, Callable
from dataclasses import dataclass
from enum import Enum

# Windows 编码兼容
_POPEN_KWARGS = {
    "encoding": "utf-8",
    "errors": "replace",
}
if sys.platform == "win32":
    _POPEN_KWARGS["creationflags"] = subprocess.CREATE_NO_WINDOW


class PmkidStatus(Enum):
    IDLE = "idle"
    SCANNING = "scanning"
    COLLECTING = "collecting"
    PMKID_FOUND = "pmkid_found"
    SUCCESS = "success"
    FAILED = "failed"
    STOPPED = "stopped"


@dataclass
class PmkidEntry:
    """单条 PMKID 数据"""
    bssid: str = ""
    ssid: str = ""
    pmkid: str = ""         # PMKID 哈希值
    station_mac: str = ""   # 客户端 MAC (可能为空)
    channel: int = 0
    signal: int = 0


@dataclass
class PmkidResult:
    """PMKID 捕获结果"""
    success: bool
    output_file: str = ""
    pmkid_count: int = 0
    entries: list[PmkidEntry] = None
    hashcat_file: str = ""  # 可导入 hashcat 的 .hc22000 文件
    error_message: str = ""

    def __post_init__(self):
        if self.entries is None:
            self.entries = []


class PmidCaptor:
    """PMKID 捕获器"""

    def __init__(self, log_callback: Optional[Callable[[str], None]] = None):
        self.log = log_callback or print
        self._hcxdump_proc: Optional[subprocess.Popen] = None
        self._monitor_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._status = PmkidStatus.IDLE
        self._output_dir = ""
        self._output_prefix = ""
        self._pmkid_entries: list[PmkidEntry] = []

        # 回调
        self.on_status_change: Optional[Callable[[PmkidStatus, str], None]] = None
        self.on_pmkid_found: Optional[Callable[[PmkidEntry], None]] = None

    @property
    def status(self) -> PmkidStatus:
        return self._status

    def _set_status(self, status: PmkidStatus, detail: str = ""):
        self._status = status
        self._log(f"[{status.value}] {detail}")
        if self.on_status_change:
            self.on_status_change(status, detail)

    # ──────────────────────────────
    #  hcxdumptool 捕获
    # ──────────────────────────────

    def start_hcxdump_capture(
        self,
        iface: str,
        channel: Optional[int] = None,
        bssid_filter: Optional[str] = None,
        output_dir: str = "",
        duration: int = 120
    ) -> bool:
        """
        使用 hcxdumptool 捕获 PMKID
        - iface: Monitor 模式网卡
        - channel: 指定信道 (None=全部信道跳转)
        - bssid_filter: 只捕获指定 AP
        - output_dir: 输出目录
        - duration: 捕获时长（秒）
        """
        if self._hcxdump_proc and self._hcxdump_proc.poll() is None:
            self._log("⚠ 已有 PMKID 捕获在运行")
            return False

        self._stop_event.clear()
        self._pmkid_entries.clear()
        self._output_dir = output_dir or os.path.join(os.path.dirname(__file__), "captures")
        os.makedirs(self._output_dir, exist_ok=True)

        timestamp = time.strftime("%Y%m%d_%H%M%S")
        self._output_prefix = os.path.join(self._output_dir, f"pmkid_{timestamp}")

        self._set_status(PmkidStatus.SCANNING, "启动 hcxdumptool 扫描 PMKID...")

        self._monitor_thread = threading.Thread(
            target=self._hcxdump_worker,
            args=(iface, channel, bssid_filter, duration),
            daemon=True
        )
        self._monitor_thread.start()
        return True

    def _hcxdump_worker(self, iface: str, channel: Optional[int], bssid_filter: Optional[str], duration: int):
        """hcxdumptool 工作线程"""
        try:
            pcapng_file = self._output_prefix + ".pcapng"

            cmd = [
                "hcxdumptool",
                "-i", iface,
                "-o", pcapng_file,
                "--enable_status=1"       # 实时状态输出
            ]

            if channel:
                cmd.extend(["-c", str(channel)])
            if bssid_filter:
                cmd.extend(["--filterlist_ap", self._create_filter_file(bssid_filter)])

            self._hcxdump_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=1,
                **_POPEN_KWARGS
            )

            self._set_status(PmkidStatus.COLLECTING, "正在收集 PMKID...")

            start_time = time.time()
            last_report = 0

            for line in iter(self._hcxdump_proc.stdout.readline, ""):
                if self._stop_event.is_set():
                    break

                line_stripped = line.strip()
                if line_stripped:
                    self._log(f"   [hcxdump] {line_stripped}")

                # 检测 PMKID
                if "PMKID" in line.upper():
                    entry = self._parse_pmkid_line(line)
                    if entry:
                        self._pmkid_entries.append(entry)
                        self._set_status(PmkidStatus.PMKID_FOUND,
                                         f"发现 PMKID: {entry.ssid or entry.bssid}")
                        if self.on_pmkid_found:
                            self.on_pmkid_found(entry)

                # 定期报告
                elapsed = time.time() - start_time
                if elapsed - last_report > 15:
                    self._set_status(PmkidStatus.COLLECTING,
                                     f"收集中... {int(elapsed)}s / {duration}s ({len(self._pmkid_entries)} PMKIDs)")
                    last_report = elapsed

                # 超时
                if elapsed > duration:
                    break

            # 停止 hcxdumptool
            self._stop_hcxdump()

            # 转换 pcapng 为 hashcat 格式
            hashcat_file = self._convert_to_hashcat(pcapng_file)

            if self._pmkid_entries:
                self._set_status(PmkidStatus.SUCCESS,
                                 f"✅ 捕获 {len(self._pmkid_entries)} 个 PMKID")
            else:
                self._set_status(PmkidStatus.FAILED, "未发现 PMKID")

        except FileNotFoundError:
            self._set_status(PmkidStatus.FAILED,
                             "hcxdumptool 未安装，请安装 hcxtools")
        except Exception as e:
            self._set_status(PmkidStatus.FAILED, str(e))

    # ──────────────────────────────
    #  airodump-ng 备选方案 (PMKID 通过 --pmkid 选项)
    # ──────────────────────────────

    def start_airodump_pmkid(
        self,
        iface: str,
        channel: Optional[int] = None,
        bssid_filter: Optional[str] = None,
        output_dir: str = "",
        duration: int = 120
    ) -> bool:
        """
        使用 airodump-ng 捕获 PMKID（备选方案）
        新版 airodump-ng 支持 --pmkid 参数
        """
        if self._hcxdump_proc and self._hcxdump_proc.poll() is None:
            self._log("⚠ 已有捕获在运行")
            return False

        self._stop_event.clear()
        self._pmkid_entries.clear()
        self._output_dir = output_dir or os.path.join(os.path.dirname(__file__), "captures")
        os.makedirs(self._output_dir, exist_ok=True)

        timestamp = time.strftime("%Y%m%d_%H%M%S")
        self._output_prefix = os.path.join(self._output_dir, f"pmkid_airodump_{timestamp}")

        self._set_status(PmkidStatus.SCANNING, "启动 airodump-ng PMKID 扫描...")

        self._monitor_thread = threading.Thread(
            target=self._airodump_pmkid_worker,
            args=(iface, channel, bssid_filter, duration),
            daemon=True
        )
        self._monitor_thread.start()
        return True

    def _airodump_pmkid_worker(self, iface: str, channel: Optional[int], bssid_filter: Optional[str], duration: int):
        """airodump-ng PMKID 工作线程"""
        try:
            cmd = [
                "airodump-ng",
                "--pmkid",                # 启用 PMKID 捕获
                "-w", self._output_prefix,
                "--output-format", "pcap,csv",
                iface
            ]

            if channel:
                cmd.extend(["-c", str(channel)])
            if bssid_filter:
                cmd.extend(["--bssid", bssid_filter])

            self._hcxdump_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=1,
                **_POPEN_KWARGS
            )

            self._set_status(PmkidStatus.COLLECTING, "正在收集 PMKID (airodump-ng)...")

            start_time = time.time()
            last_report = 0

            for line in iter(self._hcxdump_proc.stdout.readline, ""):
                if self._stop_event.is_set():
                    break

                if "PMKID" in line.upper():
                    entry = self._parse_pmkid_line(line)
                    if entry:
                        self._pmkid_entries.append(entry)
                        self._set_status(PmkidStatus.PMKID_FOUND,
                                         f"发现 PMKID: {entry.ssid or entry.bssid}")
                        if self.on_pmkid_found:
                            self.on_pmkid_found(entry)

                elapsed = time.time() - start_time
                if elapsed - last_report > 15:
                    self._set_status(PmkidStatus.COLLECTING,
                                     f"收集中... {int(elapsed)}s / {duration}s ({len(self._pmkid_entries)} PMKIDs)")
                    last_report = elapsed

                if elapsed > duration:
                    break

            if self._pmkid_entries:
                self._set_status(PmkidStatus.SUCCESS,
                                 f"✅ 捕获 {len(self._pmkid_entries)} 个 PMKID")
            else:
                self._set_status(PmkidStatus.FAILED, "未发现 PMKID")

        except FileNotFoundError:
            self._set_status(PmkidStatus.FAILED, "airodump-ng 未安装")
        except Exception as e:
            self._set_status(PmkidStatus.FAILED, str(e))

    # ──────────────────────────────
    #  停止 & 转换
    # ──────────────────────────────

    def stop(self):
        """停止捕获"""
        self._stop_event.set()
        self._stop_hcxdump()
        self._set_status(PmkidStatus.STOPPED, "捕获已停止")

    def _stop_hcxdump(self):
        """停止 hcxdumptool 进程"""
        if self._hcxdump_proc and self._hcxdump_proc.poll() is None:
            try:
                self._hcxdump_proc.terminate()
                self._hcxdump_proc.wait(timeout=5)
            except Exception:
                try:
                    self._hcxdump_proc.kill()
                except Exception:
                    pass

    def _convert_to_hashcat(self, pcapng_file: str) -> str:
        """
        将 pcapng 转换为 hashcat 可用的 .hc22000 格式
        使用 hcxpcapngtool
        """
        hashcat_file = self._output_prefix + ".hc22000"
        try:
            result = subprocess.run(
                ["hcxpcapngtool", "-o", hashcat_file, pcapng_file],
                capture_output=True, timeout=30,
                **_POPEN_KWARGS
            )
            self._log(f"   [转换] {result.stdout.strip()}")
            if os.path.exists(hashcat_file):
                size_kb = os.path.getsize(hashcat_file) / 1024
                self._log(f"   ✅ hashcat 文件已生成: {hashcat_file} ({size_kb:.1f} KB)")
                return hashcat_file
        except FileNotFoundError:
            self._log("   ⚠ hcxpcapngtool 未安装，跳过转换")
        except Exception as e:
            self._log(f"   ⚠ 转换失败: {e}")
        return ""

    def get_result(self) -> PmkidResult:
        """获取捕获结果"""
        pcapng_file = self._output_prefix + ".pcapng" if self._output_prefix else ""
        hashcat_file = self._output_prefix + ".hc22000" if self._output_prefix else ""

        return PmkidResult(
            success=len(self._pmkid_entries) > 0,
            output_file=pcapng_file if os.path.exists(pcapng_file) else "",
            pmkid_count=len(self._pmkid_entries),
            entries=list(self._pmkid_entries),
            hashcat_file=hashcat_file if os.path.exists(hashcat_file) else ""
        )

    # ──────────────────────────────
    #  工具方法
    # ──────────────────────────────

    def _parse_pmkid_line(self, line: str) -> Optional[PmkidEntry]:
        """从输出行解析 PMKID 数据"""
        # hcxdumptool PMKID 格式示例:
        # PMKID: XX:XX:XX:XX:XX:XX [SSID] PMKID=abc123...
        pmkid_match = re.search(r'PMKID[=:]\s*([0-9A-Fa-f]{32,})', line, re.IGNORECASE)
        bssid_match = re.search(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', line)

        if pmkid_match:
            entry = PmkidEntry()
            entry.pmkid = pmkid_match.group(1)
            if bssid_match:
                entry.bssid = bssid_match.group(0)

            # 提取 SSID
            ssid_match = re.search(r'\[([^\]]+)\]', line)
            if ssid_match:
                entry.ssid = ssid_match.group(1)

            return entry
        return None

    def _create_filter_file(self, bssid: str) -> str:
        """创建 hcxdumptool 过滤器文件"""
        filter_path = os.path.join(self._output_dir, "_bssid_filter.txt")
        with open(filter_path, "w") as f:
            f.write(bssid + "\n")
        return filter_path

    def _log(self, msg: str):
        self.log(msg)


# ──────────────────────────────
#  快速捕获函数
# ──────────────────────────────

def quick_pmkid_capture(iface: str, duration: int = 60) -> PmkidResult:
    """快速 PMKID 捕获（同步）"""
    captor = PmidCaptor()
    event = threading.Event()
    result_holder = PmkidResult(success=False)

    def on_status(status: PmkidStatus, detail: str):
        nonlocal result_holder
        if status in (PmkidStatus.SUCCESS, PmkidStatus.FAILED, PmkidStatus.STOPPED):
            result_holder = captor.get_result()
            event.set()

    captor.on_status_change = on_status

    # 优先尝试 hcxdumptool，失败则回退 airodump-ng
    if not captor.start_hcxdump_capture(iface, duration=duration):
        captor.start_airodump_pmkid(iface, duration=duration)

    event.wait(timeout=duration + 30)
    captor.stop()
    return result_holder


if __name__ == "__main__":
    print("PMKID Captor 模块加载成功")
    print("用法: from pmkid_captor import PmidCaptor, quick_pmkid_capture")
