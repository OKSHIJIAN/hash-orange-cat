"""
纯 Python 复现 GPU Shader 的 SHA-256 计算，
验证是否与标准 SHA-256 一致
"""
import struct

# SHA-256 常量
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0c97, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def sha256_block(state, block):
    w = list(block[:16]) + [0] * 48
    for i in range(16, 64):
        s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF

    a, b, c, d = state[0], state[1], state[2], state[3]
    e, f, g, h = state[4], state[5], state[6], state[7]

    for i in range(64):
        S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + S1 + ch + K[i] + w[i]) & 0xFFFFFFFF
        S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f, e = g, f, e, (d + temp1) & 0xFFFFFFFF
        d, c, b, a = c, b, a, (temp1 + temp2) & 0xFFFFFFFF

    state[0] = (state[0] + a) & 0xFFFFFFFF
    state[1] = (state[1] + b) & 0xFFFFFFFF
    state[2] = (state[2] + c) & 0xFFFFFFFF
    state[3] = (state[3] + d) & 0xFFFFFFFF
    state[4] = (state[4] + e) & 0xFFFFFFFF
    state[5] = (state[5] + f) & 0xFFFFFFFF
    state[6] = (state[6] + g) & 0xFFFFFFFF
    state[7] = (state[7] + h) & 0xFFFFFFFF


def gpu_sha256(word_bytes):
    """模拟 GPU shader 的 SHA-256 (修复后: big-endian 编码)"""
    block = [0] * 64
    byte_len = len(word_bytes)

    # big-endian 打包字节到 u32
    for b in range(0, byte_len, 4):
        u32_idx = b // 4
        val = 0
        for j in range(4):
            if b + j < byte_len:
                val = (val << 8) | word_bytes[b + j]
            else:
                val = val << 8
        block[u32_idx] = val

    # padding: 0x80 放在消息末尾
    pad_byte = byte_len
    pad_word = pad_byte // 4
    pad_in_word = pad_byte % 4
    pad_shift = (3 - pad_in_word) * 8
    block[pad_word] |= (0x80 << pad_shift)

    # 长度 (big-endian 64-bit): block[14]=高32位, block[15]=低32位
    block[14] = 0
    block[15] = byte_len * 8

    # 初始状态
    state = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]

    sha256_block(state, block)

    # 输出
    result = b""
    for s in state:
        result += struct.pack(">I", s)
    return result.hex()


import hashlib

pw = b"m7gcmmd5"
gpu_hash = gpu_sha256(pw)
std_hash = hashlib.sha256(pw).hexdigest()

print(f"GPU SHA-256:  {gpu_hash}")
print(f"Std SHA-256:  {std_hash}")
print(f"Match: {gpu_hash == std_hash}")

# 也测试其他常见密码
for test_pw in [b"admin", b"12345678", b"password"]:
    g = gpu_sha256(test_pw)
    s = hashlib.sha256(test_pw).hexdigest()
    ok = "OK" if g == s else "MISMATCH"
    print(f"{test_pw.decode()}: {ok}")
