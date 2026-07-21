"""
wifi_scanner.py - 无线网卡检测 + 周边 AP 扫描模块
依赖: aircrack-ng 套件 (airmon-ng, airodump-ng)
"""

import subprocess
import re
import threading
import time
import os
import sys
from dataclasses import dataclass, field
from typing import Optional, Callable

# Windows 上 subprocess 默认用 GBK 编码，工具输出可能含特殊字符
_POPEN_KWARGS = {
    "encoding": "utf-8",
    "errors": "replace",
}
if sys.platform == "win32":
    _POPEN_KWARGS["creationflags"] = subprocess.CREATE_NO_WINDOW


@dataclass
class NetworkInterface:
    """无线网卡信息"""
    name: str           # 接口名，如 wlan0
    chipset: str = ""   # 芯片型号
    driver: str = ""    # 驱动名称
    mac: str = ""       # MAC 地址
    mode: str = "managed"  # managed / monitor
    is_monitor: bool = False


@dataclass
class AccessPoint:
    """扫描到的 AP 信息"""
    bssid: str          # MAC 地址
    ssid: str           # 网络名称
    channel: int        # 信道
    signal: int         # 信号强度 dBm
    encryption: str     # 加密方式 WPA2/WPA3/WEP/OPEN
    clients: int = 0    # 连接客户端数
    vendor: str = ""    # 厂商（从 MAC 前缀推断）
    first_seen: float = 0.0
    last_seen: float = 0.0


class WifiScanner:
    """Wi-Fi 扫描器"""

    def __init__(self, log_callback: Optional[Callable[[str], None]] = None):
        self.log = log_callback or print
        self._scan_process: Optional[subprocess.Popen] = None
        self._scan_thread: Optional[threading.Thread] = None
        self._stop_scan = threading.Event()
        self.aps: dict[str, AccessPoint] = {}  # bssid -> AP
        self.on_ap_update: Optional[Callable[[list[AccessPoint]], None]] = None
        self._interfaces_cache: list[NetworkInterface] = []

    # ──────────────────────────────
    #  网卡检测
    # ──────────────────────────────

    def detect_interfaces(self) -> list[NetworkInterface]:
        """检测系统中的无线网卡"""
        interfaces = []
        self._log("🔍 正在检测无线网卡...")

        # 方法1: 通过 netsh wlan (Windows 原生)
        if sys.platform == "win32":
            interfaces = self._detect_windows_netsh()

        # 方法2: 通过 iwconfig (Linux / WSL / Cygwin)
        if not interfaces:
            interfaces = self._detect_iwconfig()

        # 方法3: 通过 airmon-ng (需 aircrack-ng)
        if not interfaces:
            interfaces = self._detect_airmon()

        # 方法4: 通过 iw dev (Linux)
        if not interfaces and sys.platform != "win32":
            interfaces = self._detect_iw_dev()

        self._interfaces_cache = interfaces

        if interfaces:
            self._log(f"✅ 发现 {len(interfaces)} 个无线网卡:")
            for iface in interfaces:
                self._log(f"   ▸ {iface.name} ({iface.chipset}) - {iface.mode}")
        else:
            self._log("❌ 未检测到无线网卡，请确认:")
            self._log("   1. 无线网卡已插入并启用")
            self._log("   2. 已安装 Npcap/WinPcap 驱动")
            self._log("   3. 已安装 aircrack-ng 套件")

        return interfaces

    def _detect_windows_netsh(self) -> list[NetworkInterface]:
        """Windows: 通过 netsh wlan 检测网卡"""
        interfaces = []
        try:
            result = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True, timeout=10,
                **_POPEN_KWARGS
            )
            # 解析 netsh 输出
            current_iface = None
            for line in result.stdout.split("\n"):
                line = line.strip()
                if line.startswith("Name "):
                    if current_iface:
                        interfaces.append(current_iface)
                    name = line.split(":", 1)[-1].strip()
                    current_iface = NetworkInterface(name=name, mode="managed")
                elif current_iface:
                    if "Description" in line:
                        current_iface.chipset = line.split(":", 1)[-1].strip()
                    elif "Physical address" in line:
                        current_iface.mac = line.split(":", 1)[-1].strip().replace(" ", ":")
                    elif "Driver" in line:
                        current_iface.driver = line.split(":", 1)[-1].strip()
            if current_iface:
                interfaces.append(current_iface)
        except Exception as e:
            self._log(f"   ⚠ netsh 检测失败: {e}")
        return interfaces

    def _detect_iwconfig(self) -> list[NetworkInterface]:
        """通过 iwconfig 检测网卡"""
        interfaces = []
        try:
            result = subprocess.run(
                ["iwconfig"], capture_output=True, timeout=10,
                **_POPEN_KWARGS
            )
            current_name = ""
            for line in result.stdout.split("\n"):
                if line and not line.startswith(" ") and not line.startswith("\t"):
                    # 新接口开始
                    parts = line.split()
                    if parts:
                        current_name = parts[0]
                        iface = NetworkInterface(name=current_name)
                        if "IEEE 802.11" in line:
                            iface.mode = "managed"
                            # 提取 ESSID
                            essid_match = re.search(r'ESSID:"([^"]*)"', line)
                            if essid_match:
                                iface.chipset = essid_match.group(1)
                elif current_name:
                    mac_match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', line)
                    if mac_match:
                        # 找对应的接口
                        for iface in interfaces:
                            if iface.name == current_name:
                                iface.mac = mac_match.group(0)
            # 二次解析：完整遍历
            for block in result.stdout.split("\n\n"):
                lines = block.strip().split("\n")
                if not lines:
                    continue
                name = lines[0].split()[0] if lines[0].split() else ""
                if name and "no wireless" not in block.lower():
                    iface = NetworkInterface(name=name)
                    block_text = " ".join(lines)
                    if "Mode:Monitor" in block_text or "Mode:Monitor" in block_text.lower():
                        iface.mode = "monitor"
                        iface.is_monitor = True
                    else:
                        iface.mode = "managed"
                    mac_match = re.search(r'([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', block_text)
                    if mac_match:
                        iface.mac = mac_match.group(0)
                    interfaces.append(iface)
        except FileNotFoundError:
            pass  # iwconfig 不可用
        except Exception as e:
            self._log(f"   ⚠ iwconfig 检测失败: {e}")
        return interfaces

    def _detect_airmon(self) -> list[NetworkInterface]:
        """通过 airmon-ng 检测网卡"""
        interfaces = []
        try:
            result = subprocess.run(
                ["airmon-ng"], capture_output=True, timeout=15,
                **_POPEN_KWARGS
            )
            for line in result.stdout.split("\n"):
                line = line.strip()
                if not line or "Interface" in line or "PHY" in line:
                    continue
                parts = line.split()
                if len(parts) >= 3:
                    name = parts[0]
                    chipset = parts[2] if len(parts) > 2 else ""
                    driver = parts[3] if len(parts) > 3 else ""
                    interfaces.append(NetworkInterface(
                        name=name, chipset=chipset, driver=driver
                    ))
        except FileNotFoundError:
            pass
        except Exception as e:
            self._log(f"   ⚠ airmon-ng 检测失败: {e}")
        return interfaces

    def _detect_iw_dev(self) -> list[NetworkInterface]:
        """Linux: 通过 iw dev 检测网卡"""
        interfaces = []
        try:
            result = subprocess.run(
                ["iw", "dev"], capture_output=True, timeout=10,
                **_POPEN_KWARGS
            )
            current_iface = None
            for line in result.stdout.split("\n"):
                line = line.strip()
                if line.startswith("Interface "):
                    if current_iface:
                        interfaces.append(current_iface)
                    name = line.split()[-1]
                    current_iface = NetworkInterface(name=name)
                elif current_iface and "addr " in line:
                    current_iface.mac = line.split()[-1]
                elif current_iface and "type " in line:
                    if "monitor" in line.lower():
                        current_iface.mode = "monitor"
                        current_iface.is_monitor = True
            if current_iface:
                interfaces.append(current_iface)
        except FileNotFoundError:
            pass
        except Exception as e:
            self._log(f"   ⚠ iw dev 检测失败: {e}")
        return interfaces

    # ──────────────────────────────
    #  Monitor Mode 管理
    # ──────────────────────────────

    def enable_monitor_mode(self, iface_name: str) -> tuple[bool, str]:
        """启用监听模式，返回 (成功, 新接口名或错误信息)"""
        self._log(f"🔄 正在将 {iface_name} 切换为 Monitor 模式...")

        # 先检查是否已经是 Monitor 模式
        for iface in self._interfaces_cache:
            if iface.name == iface_name and iface.is_monitor:
                self._log(f"✅ {iface_name} 已是 Monitor 模式")
                return True, iface_name

        try:
            # 使用 airmon-ng start
            result = subprocess.run(
                ["airmon-ng", "start", iface_name],
                capture_output=True, timeout=30,
                **_POPEN_KWARGS
            )
            output = result.stdout + result.stderr
            self._log(output)

            # 查找 monitor 模式接口名 (通常是 wlan0mon 或 mon0)
            mon_match = re.search(r'(monitor mode enabled on|monitor mode vif enabled for)\s+(\S+)', output, re.IGNORECASE)
            if mon_match:
                mon_name = mon_match.group(2)
                self._log(f"✅ Monitor 模式已启用: {mon_name}")
                return True, mon_name

            # 尝试 wlan0mon 格式
            mon_name = iface_name + "mon"
            if mon_name in output:
                self._log(f"✅ Monitor 模式已启用: {mon_name}")
                return True, mon_name

            # 检查常见命名
            for suffix in ["mon", "mon0"]:
                test_name = iface_name + suffix
                try:
                    check = subprocess.run(
                        ["iwconfig", test_name],
                        capture_output=True, timeout=5,
                        **_POPEN_KWARGS
                    )
                    if "Monitor" in check.stdout:
                        self._log(f"✅ 检测到 Monitor 接口: {test_name}")
                        return True, test_name
                except Exception:
                    pass

            # Windows 上 netsh 方式
            if sys.platform == "win32":
                self._log("⚠ Windows 上 Monitor 模式需要网卡驱动支持")
                self._log("  请确保网卡芯片支持监听模式（如 RTL8812AU, MT7612U）")
                return False, "Windows Monitor 模式需要兼容网卡"

            return False, "无法确认 Monitor 模式状态"
        except FileNotFoundError:
            self._log("❌ 未找到 airmon-ng，请安装 aircrack-ng 套件")
            return False, "aircrack-ng 未安装"
        except Exception as e:
            return False, str(e)

    def disable_monitor_mode(self, iface_name: str) -> bool:
        """退出监听模式，恢复 managed 模式"""
        self._log(f"🔄 正在恢复 {iface_name} 为 Managed 模式...")
        try:
            subprocess.run(
                ["airmon-ng", "stop", iface_name],
                capture_output=True, timeout=30,
                **_POPEN_KWARGS
            )
            self._log(f"✅ {iface_name} 已恢复 Managed 模式")
            return True
        except Exception as e:
            self._log(f"❌ 恢复失败: {e}")
            return False

    # ──────────────────────────────
    #  AP 扫描
    # ──────────────────────────────

    def start_scan(self, iface_name: str, channel: Optional[int] = None) -> bool:
        """
        启动周边 AP 扫描（后台线程）
        - iface_name: Monitor 模式网卡名
        - channel: 指定信道扫描 (1-14)，None 为信道跳转
        """
        if self._scan_process and self._scan_process.poll() is None:
            self._log("⚠ 扫描已在运行中")
            return False

        self._stop_scan.clear()
        self.aps.clear()

        self._scan_thread = threading.Thread(
            target=self._scan_worker,
            args=(iface_name, channel),
            daemon=True
        )
        self._scan_thread.start()
        return True

    def stop_scan(self):
        """停止扫描"""
        self._stop_scan.set()
        if self._scan_process:
            try:
                self._scan_process.terminate()
                self._scan_process.wait(timeout=5)
            except Exception:
                try:
                    self._scan_process.kill()
                except Exception:
                    pass
        self._log("⏹ 扫描已停止")

    def _scan_worker(self, iface_name: str, channel: Optional[int]):
        """扫描工作线程"""
        self._log(f"📡 开始扫描周边 Wi-Fi (网卡: {iface_name})...")

        # 构建 airodump-ng 命令
        cmd = ["airodump-ng"]
        if channel:
            cmd.extend(["-c", str(channel)])
        cmd.extend([
            "--output-format", "csv",
            "-w", os.path.join(os.path.dirname(__file__), "_scan_temp"),
            iface_name
        ])

        try:
            self._scan_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=1,
                **_POPEN_KWARGS
            )

            # 读取 airodump-ng 的 stdout 解析 AP
            now = time.time()
            for line in iter(self._scan_process.stdout.readline, ""):
                if self._stop_scan.is_set():
                    break

                line = line.strip()
                if not line:
                    continue

                # 解析 airodump-ng CSV 输出行
                # 格式: BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
                parts = line.split(",")
                if len(parts) >= 14 and ":" in parts[0] and len(parts[0]) == 17:
                    try:
                        bssid = parts[0].strip()
                        channel_ap = int(parts[3].strip()) if parts[3].strip() else 0
                        privacy = parts[5].strip()
                        cipher = parts[6].strip() if len(parts) > 6 else ""
                        auth = parts[7].strip() if len(parts) > 7 else ""
                        power = int(parts[8].strip()) if parts[8].strip() and parts[8].strip() != "-1" else 0
                        essid = parts[13].strip() if len(parts) > 13 else ""

                        if bssid and bssid != "BSSID":
                            # 判断加密方式
                            enc = self._parse_encryption(privacy, cipher, auth)

                            ap = AccessPoint(
                                bssid=bssid,
                                ssid=essid if essid else "<隐藏网络>",
                                channel=channel_ap,
                                signal=power,
                                encryption=enc,
                                first_seen=now,
                                last_seen=now
                            )
                            self.aps[bssid] = ap
                    except (ValueError, IndexError):
                        pass

                # 定期回调更新
                if self.on_ap_update and len(self.aps) > 0:
                    self.on_ap_update(list(self.aps.values()))

        except FileNotFoundError:
            self._log("❌ 未找到 airodump-ng，请安装 aircrack-ng 套件")
        except Exception as e:
            self._log(f"❌ 扫描出错: {e}")
        finally:
            self._log(f"📡 扫描结束，共发现 {len(self.aps)} 个 AP")

    def _parse_encryption(self, privacy: str, cipher: str, auth: str) -> str:
        """解析加密方式"""
        upper = (privacy + cipher + auth).upper()
        if "WPA3" in upper:
            return "WPA3"
        if "WPA2" in upper or "CCMP" in upper or "WPA" in upper:
            return "WPA2"
        if "WEP" in upper:
            return "WEP"
        if "OPN" in upper or not privacy:
            return "OPEN"
        return privacy if privacy else "Unknown"

    def _log(self, msg: str):
        self.log(msg)


# ──────────────────────────────
#  工具函数
# ──────────────────────────────

def get_default_interface() -> Optional[str]:
    """快速获取默认无线网卡名"""
    scanner = WifiScanner()
    ifaces = scanner.detect_interfaces()
    if ifaces:
        return ifaces[0].name
    return None


if __name__ == "__main__":
    # 测试
    scanner = WifiScanner()
    ifaces = scanner.detect_interfaces()
    print(f"\n找到 {len(ifaces)} 个网卡:")
    for i in ifaces:
        print(f"  {i.name}: {i.chipset} [{i.mode}]")
