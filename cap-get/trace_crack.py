"""
完整模拟哈希橘猫破解链路
从文件上传 → 解析 → GPU hash → 匹配
"""
import hashlib
import re

PASSWORD = "m7gcmmd5"
TARGET_HEX = hashlib.sha256(PASSWORD.encode()).hexdigest()
print(f"SHA-256({PASSWORD}) = {TARGET_HEX}")

# ============================================================
# Step 1: 模拟 FileReader.readAsText 的结果
# ============================================================
with open(r"C:\Users\RD-jinshan\Documents\sdev\cap\cap-get\test_pass.hccapx", "r") as f:
    content = f.read()

print(f"\n=== Step 1: 文件内容 ===")
print(f"content = {repr(content)}")
print(f"length = {len(content)} bytes")

# ============================================================
# Step 2: 模拟 CAPParser.parse() 的分发逻辑
# ============================================================
ext = "hccapx"
print(f"\n=== Step 2: 后缀 = {ext} ===")
print(f"走 parseHCCAPX(text) 分支 ✓")

# ============================================================
# Step 3: 模拟 parseHCCAPX
# ============================================================
lines = content.split('\n')
lines = [l.strip() for l in lines if l.strip()]
print(f"\n=== Step 3: parseHCCAPX ===")
print(f"lines = {lines}")

result = None
for line in lines:
    print(f"  line = {repr(line)}")
    
    # 纯 hex 检测
    if re.match(r'^[0-9a-fA-F]{64}$', line):
        result = {
            "filename": "test_pass.hccapx",
            "hash": line,
            "ssid": "Custom",
            "mac_ap": "",
            "mac_sta": "",
            "type": "SHA256",
        }
        print(f"  → 匹配纯 SHA-256 hex ✓")
        break
    
    # 传统 hccapx 格式
    parts = line.split('*')
    print(f"  parts = {parts}, len = {len(parts)}")
    if len(parts) >= 4:
        result = {
            "filename": "test_pass.hccapx",
            "hash": ":".join(parts[:4]),
            "ssid": parts[5] if len(parts) > 5 else "Unknown",
        }
        print(f"  → 匹配 hccapx 格式, hash = {result['hash']}")
        break

print(f"\nresult = {result}")

if not result or not result.get("hash"):
    print("[FAIL] parseHCCAPX 返回 null/无 hash")
    exit(1)

hashId = result["hash"]
print(f"hashId = {hashId}")

# ============================================================
# Step 4: 模拟 _normalizeTargetHash
# ============================================================
print(f"\n=== Step 4: _normalizeTargetHash ===")
hex_lower = hashId.lower()
if re.match(r'^[0-9a-f]{64}$', hex_lower):
    target = hex_lower
    print(f"  是 64 字符 hex → 直接用作目标")
else:
    print(f"  不是 64 字符 hex → 做 SHA-256")
    target = hashlib.sha256(hashId.encode()).hexdigest()
print(f"  target = {target}")

# ============================================================
# Step 5: 模拟 GPU hashBatch（字典破解）
# ============================================================
print(f"\n=== Step 5: GPU 破解 ===")
# 模拟字典
dict_words = ["admin", "12345678", "password", "m7gcmmd5", "test123"]
for word in dict_words:
    word_sha = hashlib.sha256(word.encode()).hexdigest()
    match = "✓" if word_sha == target else "✗"
    print(f"  SHA-256({word}) = {word_sha[:20]}... {match}")
    if word_sha == target:
        print(f"\n[OK] 破解成功! 密码: {word}")
        exit(0)

print(f"\n[FAIL] 未找到匹配")
