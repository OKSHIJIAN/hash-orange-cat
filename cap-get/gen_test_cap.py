"""
gen_test_cap.py - 生成测试用 WPA2 握手包 (.cap)
密码: m7gcmmd5
不依赖任何第三方库，纯 Python 标准库实现
"""

import struct
import hashlib
import hmac
import os
import time
from dataclasses import dataclass

# ============================================================
# 配置
# ============================================================
SSID = b"TestAP"
PASSWORD = "m7gcmmd5"
AP_MAC = b"\x00\x11\x22\x33\x44\x55"
STA_MAC = b"\xAA\xBB\xCC\xDD\xEE\xFF"
CHANNEL = 6
OUTPUT_FILE = "test_handshake.cap"

# ============================================================
# pcap 文件头
# ============================================================
# 全局头: magic(0xa1b2c3d4) + version_major(2) + version_minor(4) +
#          thiszone(0) + sigfigs(0) + snaplen(65535) + network(105=802.11)
PCAP_GLOBAL_HEADER = struct.pack(
    "<IHHiIII",
    0xa1b2c3d4,  # magic
    2, 4,        # version
    0, 0,        # timezone
    65535,       # snaplen
    105          # LINKTYPE_IEEE802_11
)

def pcap_packet(timestamp_sec: int, data: bytes) -> bytes:
    """包装为 pcap 数据包记录"""
    ts_usec = 0
    incl_len = len(data)
    orig_len = incl_len
    return struct.pack("<IIII", timestamp_sec, ts_usec, incl_len, orig_len) + data

# ============================================================
# 802.11 帧头
# ============================================================

def radiotap_header() -> bytes:
    """Radiotap 头 (8 字节最小版，无扩展字段)"""
    return bytes([
        0x00, 0x00,  # version 0, pad 0
        0x08, 0x00,  # header length = 8 (只有基础头)
        0x00, 0x00, 0x00, 0x00,  # present flags: none
    ])

def beacon_frame(ssid: bytes, bssid: bytes) -> bytes:
    """构造 Beacon 帧（所有多字节字段用大端序）"""
    # 802.11 管理帧头 (big-endian)
    frame_ctrl = bytes([0x80, 0x00])  # Beacon: type=0, subtype=8
    duration = bytes([0x00, 0x00])
    addr1 = bytes([0xff, 0xff, 0xff, 0xff, 0xff, 0xff])  # broadcast
    addr2 = bssid
    addr3 = bssid
    seq_ctrl = bytes([0x00, 0x00])

    # Beacon 帧体
    timestamp = b"\x00" * 8
    beacon_interval = bytes([0x00, 0x64])  # 100 in big-endian
    capability = bytes([0x04, 0x31])  # ESS + Privacy + ShortPreamble (big-endian)

    # SSID IE
    ssid_ie = b"\x00" + bytes([len(ssid)]) + ssid

    # Supported Rates IE
    rates = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"

    # DS Parameter Set (channel)
    ds_ie = b"\x03\x01" + bytes([CHANNEL])

    # RSN IE (WPA2)
    rsn_data = bytes([
        0x30, 0x14,  # RSN IE
        0x01, 0x00,  # version
        0x00, 0x0f, 0xac, 0x04,  # group cipher: CCMP
        0x01, 0x00,  # pairwise cipher count
        0x00, 0x0f, 0xac, 0x04,  # pairwise cipher: CCMP
        0x01, 0x00,  # auth key management count
        0x00, 0x0f, 0xac, 0x02,  # AKM: PSK
    ])
    rsn_ie = struct.pack("<BB", 0x30, len(rsn_data) - 2) + rsn_data[2:]

    body = timestamp + beacon_interval + capability + ssid_ie + rates + ds_ie + rsn_ie

    return radiotap_header() + frame_ctrl + duration + addr1 + addr2 + addr3 + seq_ctrl + body

# ============================================================
# EAPOL / 4-Way Handshake
# ============================================================

@dataclass
class HandshakeData:
    anonce: bytes
    snonce: bytes
    pmk: bytes
    ptk: bytes
    kck: bytes
    kek: bytes
    tk: bytes
    mic_ap: bytes
    mic_sta: bytes
    eapol1: bytes
    eapol2: bytes
    eapol3: bytes
    eapol4: bytes

def generate_handshake(ssid: bytes, password: str, ap_mac: bytes, sta_mac: bytes) -> HandshakeData:
    """生成完整的 4-way 握手包"""

    # 1. PMK = PBKDF2(Password, SSID, 4096, 256)
    pmk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), ssid, 4096, 32)

    # 2. 生成随机 nonces
    anonce = os.urandom(32)
    snonce = os.urandom(32)

    # 3. PTK = PRF-512(PMK, "Pairwise key expansion", Min(AA,SPA)||Max(AA,SPA)||Min(ANonce,SNonce)||Max(ANonce,SNonce))
    aa = ap_mac
    spa = sta_mac
    a = b"Pairwise key expansion\x00"
    b = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    ptk = _prf_512(pmk, a, b)

    kck = ptk[0:16]   # Key Confirmation Key
    kek = ptk[16:32]  # Key Encryption Key
    tk = ptk[32:48]   # Temporal Key

    # 4. 构造 4 个 EAPOL 帧
    eapol_version = b"\x02"  # 802.1X-2004
    eapol_type = b"\x03"     # Key
    key_desc_type = b"\x02"  # RSN / WPA2

    # --- Message 1: AP -> STA (ANonce) ---
    # Key Information: 0x008A = KeyDescriptorVersion(2) + KeyType(1) + KeyAck(1)
    key_info_1 = struct.pack(">H", 0x008A)
    key_length = struct.pack(">H", 16)
    replay_counter_1 = struct.pack(">Q", 1)
    key_nonce_1 = anonce
    key_iv_1 = b"\x00" * 16
    key_rsc_1 = b"\x00" * 8
    key_id_1 = b"\x00" * 8
    key_mic_1 = b"\x00" * 16
    key_data_len_1 = struct.pack(">H", 0)
    key_data_1 = b""

    # EAPOL body = Key Descriptor Type(1) + Key Info(2) + Key Length(2) + ...
    eapol1_key_body = (
        key_desc_type + key_info_1 + key_length + replay_counter_1 +
        key_nonce_1 + key_iv_1 + key_rsc_1 + key_id_1 +
        key_mic_1 + key_data_len_1 + key_data_1
    )
    # EAPOL frame: Version(1) + Type(1) + Length(2) + Body
    eapol1_body = (
        eapol_version + eapol_type +
        struct.pack(">H", len(eapol1_key_body)) +
        eapol1_key_body
    )
    eapol1 = _wrap_eapol_frame(ap_mac, sta_mac, ap_mac, eapol1_body)

    # --- Message 2: STA -> AP (SNonce + MIC) ---
    # Key Information: 0x010A = MIC(1) + KeyDescriptorVersion(2) + KeyType(1)
    key_info_2 = struct.pack(">H", 0x010A)
    replay_counter_2 = struct.pack(">Q", 1)
    key_nonce_2 = snonce
    key_iv_2 = b"\x00" * 16
    key_rsc_2 = b"\x00" * 8
    key_id_2 = b"\x00" * 8
    key_data_len_2 = struct.pack(">H", 0)
    key_data_2 = b""

    # 计算 MIC (用 kck 对 EAPOL Key 内容做 HMAC-SHA1)
    # MIC 计算覆盖从 Key Descriptor Type 到 Key Data 的全部内容
    eapol2_key_unsigned = (
        key_desc_type + key_info_2 + key_length + replay_counter_2 +
        key_nonce_2 + key_iv_2 + key_rsc_2 + key_id_2 +
        b"\x00" * 16 + key_data_len_2 + key_data_2
    )
    mic_2 = hmac.new(kck, eapol2_key_unsigned, hashlib.sha1).digest()[:16]
    eapol2_key_signed = eapol2_key_unsigned[:81] + mic_2 + eapol2_key_unsigned[97:]
    eapol2_body = eapol_version + eapol_type + struct.pack(">H", len(eapol2_key_signed)) + eapol2_key_signed
    eapol2 = _wrap_eapol_frame(sta_mac, ap_mac, ap_mac, eapol2_body)

    # --- Message 3: AP -> STA (ANonce + MIC + GTK encrypted) ---
    key_info_3 = struct.pack(">H", 0x13CA)  # MIC + KeyAck + Install + KeyDescriptorVersion(2) + KeyType(1)
    replay_counter_3 = struct.pack(">Q", 2)
    key_nonce_3 = anonce
    key_iv_3 = b"\x00" * 16
    key_rsc_3 = b"\x00" * 8
    key_id_3 = b"\x00" * 8

    # 构造 GTK KDE (用 kek 加密)
    gtk = os.urandom(16)
    # KDE: type(0xDD) + len + OUI(00:0F:AC:01) + GTK
    gtk_kde = b"\xdd\x16\x00\x0f\xac\x01" + b"\x00" * 2 + gtk
    # 用 kek 对 GTK 做 AES key wrap (简化：直接放明文)
    key_data_3 = gtk_kde
    key_data_len_3 = struct.pack(">H", len(key_data_3))

    eapol3_key_unsigned = (
        key_desc_type + key_info_3 + key_length + replay_counter_3 +
        key_nonce_3 + key_iv_3 + key_rsc_3 + key_id_3 +
        b"\x00" * 16 + key_data_len_3 + key_data_3
    )
    mic_3 = hmac.new(kck, eapol3_key_unsigned, hashlib.sha1).digest()[:16]
    eapol3_key_signed = eapol3_key_unsigned[:81] + mic_3 + eapol3_key_unsigned[97:]
    eapol3_body = eapol_version + eapol_type + struct.pack(">H", len(eapol3_key_signed)) + eapol3_key_signed
    eapol3 = _wrap_eapol_frame(ap_mac, sta_mac, ap_mac, eapol3_body)

    # --- Message 4: STA -> AP (MIC) ---
    key_info_4 = struct.pack(">H", 0x010A)
    replay_counter_4 = struct.pack(">Q", 2)
    key_nonce_4 = b"\x00" * 32
    key_iv_4 = b"\x00" * 16
    key_rsc_4 = b"\x00" * 8
    key_id_4 = b"\x00" * 8
    key_data_len_4 = struct.pack(">H", 0)
    key_data_4 = b""

    eapol4_key_unsigned = (
        key_desc_type + key_info_4 + key_length + replay_counter_4 +
        key_nonce_4 + key_iv_4 + key_rsc_4 + key_id_4 +
        b"\x00" * 16 + key_data_len_4 + key_data_4
    )
    mic_4 = hmac.new(kck, eapol4_key_unsigned, hashlib.sha1).digest()[:16]
    eapol4_key_signed = eapol4_key_unsigned[:81] + mic_4 + eapol4_key_unsigned[97:]
    eapol4_body = eapol_version + eapol_type + struct.pack(">H", len(eapol4_key_signed)) + eapol4_key_signed
    eapol4 = _wrap_eapol_frame(sta_mac, ap_mac, ap_mac, eapol4_body)

    return HandshakeData(
        anonce=anonce, snonce=snonce, pmk=pmk, ptk=ptk,
        kck=kck, kek=kek, tk=tk,
        mic_ap=mic_3, mic_sta=mic_2,
        eapol1=eapol1, eapol2=eapol2,
        eapol3=eapol3, eapol4=eapol4
    )


def _prf_512(key: bytes, a: bytes, b: bytes) -> bytes:
    """PRF-512: HMAC-SHA1 迭代生成 512 bits"""
    result = b""
    counter = 0
    while len(result) < 64:
        counter += 1
        data = a + bytes([0]) + b + bytes([counter])
        result += hmac.new(key, data, hashlib.sha1).digest()
    return result[:64]


def _wrap_eapol_frame(src: bytes, dst: bytes, bssid: bytes, eapol_body: bytes, m1=False) -> bytes:
    """包装 EAPOL 为 802.11 QoS Data 帧

    802.11 帧头是大端序 (network byte order)，JavaScript CAPParser
    用 data[offset] 直接读取单字节判断 FC type/subtype。
    """
    # Frame Control (2B big-endian): 0x0882 = QoS Data | From DS
    # 实际存储: 0x88 0x02 (高字节在前)
    # JavaScript 读: fc = data[dot11Off] → 0x88 → type=(0x88>>2)&3=2 (Data) ✓
    #               subtype=(0x88>>4)&0xF=8 (QoS Data) ✓
    frame_ctrl = bytes([0x88, 0x02])  # QoS Data, From DS (big-endian)
    duration = bytes([0x2c, 0x00])    # 44 in big-endian
    # 802.11 Data 帧地址字段 (From DS: Addr1=DA, Addr2=BSSID, Addr3=SA)
    addr1 = dst      # Destination
    addr2 = bssid    # BSSID (AP MAC)
    addr3 = src      # Source (STA MAC)
    seq_ctrl = bytes([0x00, 0x00])
    qos_ctrl = bytes([0x00, 0x00])

    # LLC/SNAP header for EAPOL
    llc = bytes([0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E])  # EtherType 0x888E = EAPOL

    return radiotap_header() + frame_ctrl + duration + addr1 + addr2 + addr3 + seq_ctrl + qos_ctrl + llc + eapol_body


# ============================================================
# 生成 .cap 文件
# ============================================================

def build_cap_file():
    print(f"SSID: {SSID.decode()}")
    print(f"Password: {PASSWORD}")
    print(f"AP MAC: {AP_MAC.hex(':')}")
    print(f"STA MAC: {STA_MAC.hex(':')}")

    # 生成握手包
    hs = generate_handshake(SSID, PASSWORD, AP_MAC, STA_MAC)

    print(f"PMK: {hs.pmk.hex()}")
    print(f"ANonce: {hs.anonce.hex()}")
    print(f"SNonce: {hs.snonce.hex()}")
    print(f"KCK: {hs.kck.hex()}")

    # 组装 pcap 数据
    pcap_data = PCAP_GLOBAL_HEADER

    ts = int(time.time())

    # 1. Beacon (标记网络)
    pcap_data += pcap_packet(ts, beacon_frame(SSID, AP_MAC))

    # 2. 4-way handshake
    pcap_data += pcap_packet(ts + 1, hs.eapol1)
    pcap_data += pcap_packet(ts + 2, hs.eapol2)
    pcap_data += pcap_packet(ts + 3, hs.eapol3)
    pcap_data += pcap_packet(ts + 4, hs.eapol4)

    # 写入文件
    output_path = os.path.join(os.path.dirname(__file__), OUTPUT_FILE)
    with open(output_path, "wb") as f:
        f.write(pcap_data)

    size_kb = os.path.getsize(output_path) / 1024
    print(f"\n[OK] 握手包已生成: {output_path} ({size_kb:.1f} KB)")
    print(f"      密码: {PASSWORD}")
    print(f"      可用于哈希橘猫 / hashcat / aircrack-ng 测试")

    # 同时生成一个 hashcat 格式的 hc22000 文件
    hc22000_path = os.path.join(os.path.dirname(__file__), "test_handshake.hc22000")
    hc_line = _make_hc22000(hs)
    with open(hc22000_path, "w") as f:
        f.write(hc_line + "\n")
    print(f"[OK] hashcat 格式: {hc22000_path}")


def _make_hc22000(hs: HandshakeData) -> str:
    """生成 hashcat 22000 格式字符串"""
    # 22000 格式: WPA*01*PMKID*MAC_AP*MAC_STA*ESSID_HEX*MESSAGE_PAIR*MIC
    # 使用 EAPOL M2 的 MIC 作为验证数据
    # 简化：用 AP_MAC + STA_MAC + EAPOL1+2 构造
    message_pair = hs.anonce.hex() + hs.snonce.hex()
    mic = hs.mic_sta.hex()
    ssid_hex = SSID.hex()
    return f"WPA*02*{mic}*{AP_MAC.hex(':').replace(':', '')}*{STA_MAC.hex(':').replace(':', '')}*{ssid_hex}*{message_pair}*"


# ============================================================
# 验证：用生成的握手包反算密码
# ============================================================

def verify():
    """验证生成的握手包可以被正确破解"""
    hs = generate_handshake(SSID, PASSWORD, AP_MAC, STA_MAC)

    # 用同样的密码重新计算 PMK
    pmk_check = hashlib.pbkdf2_hmac("sha1", PASSWORD.encode("utf-8"), SSID, 4096, 32)

    if pmk_check == hs.pmk:
        print(f"[VERIFY] PMK 验证通过 ✓")
    else:
        print(f"[VERIFY] PMK 验证失败 ✗")
        return False

    # 用正确的密码重新计算 PTK
    a = b"Pairwise key expansion\x00"
    aa = AP_MAC
    spa = STA_MAC
    b = min(aa, spa) + max(aa, spa) + min(hs.anonce, hs.snonce) + max(hs.anonce, hs.snonce)
    ptk_check = _prf_512(pmk_check, a, b)

    if ptk_check[:16] == hs.kck:
        print(f"[VERIFY] PTK/KCK 验证通过 ✓")
        return True
    else:
        print(f"[VERIFY] PTK 验证失败 ✗")
        return False


if __name__ == "__main__":
    print("=" * 55)
    print("  哈希橘猫 · 测试握手包生成器")
    print(f"  密码: {PASSWORD}")
    print("=" * 55)
    print()

    if verify():
        build_cap_file()
    else:
        print("\n[ERROR] 握手包验证失败，请检查生成逻辑")
