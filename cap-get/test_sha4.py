import struct

def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

# 空字符串的 padded block
msg = b''
ml = len(msg) * 8
padded = b'\x80' + b'\x00' * 55 + struct.pack('>Q', ml)
block = [int.from_bytes(padded[i*4:(i+1)*4], 'big') for i in range(16)]

# 打印 block
print('Block[0]:', hex(block[0]))
print('Block[1]:', hex(block[1]))
print('Block[14]:', hex(block[14]))
print('Block[15]:', hex(block[15]))

# W 扩展 - 只验证前几个
w = list(block) + [0] * 48
for i in range(16, 64):
    s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3)
    s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10)
    w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF

# 标准 w[0] 和 w[1] 应该是
# w[0] = block[0] = 0x80000000
# w[1..14] = 0
# w[15] = 0
print('\nw[0]:', hex(w[0]), '(expected 0x80000000)')
print('w[1]:', hex(w[1]), '(expected 0x0)')
print('w[15]:', hex(w[15]), '(expected 0x0)')

# 手动计算 w[16]
s0_16 = rotr(w[1], 7) ^ rotr(w[1], 18) ^ (w[1] >> 3)
s1_16 = rotr(w[14], 17) ^ rotr(w[14], 19) ^ (w[14] >> 10)
w16 = (w[0] + s0_16 + w[9] + s1_16) & 0xFFFFFFFF
print('\nw[16] manual:', hex(w16))
print('w[16] from loop:', hex(w[16]))

# 第一轮压缩
a = 0x6a09e667
b = 0xbb67ae85
c = 0x3c6ef372
d = 0xa54ff53a
e = 0x510e527f
f = 0x9b05688c
g = 0x1f83d9ab
h = 0x5be0cd19

K0 = 0x428a2f98

S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
ch = (e & f) ^ ((~e & 0xFFFFFFFF) & g)
temp1 = (h + S1 + ch + K0 + w[0]) & 0xFFFFFFFF
S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
maj = (a & b) ^ (a & c) ^ (b & c)
temp2 = (S0 + maj) & 0xFFFFFFFF

print('\nRound 0:')
print('S1:', hex(S1))
print('ch:', hex(ch))
print('temp1:', hex(temp1))
print('S0:', hex(S0))
print('maj:', hex(maj))
print('temp2:', hex(temp2))
print('new_a:', hex((temp1 + temp2) & 0xFFFFFFFF))

# 预期第一轮后的 a (参考 RFC 6234 或在线计算器)
# 对于空消息: a 应该变成 0x5D6AEBCD
# 让我用在线工具验证...
