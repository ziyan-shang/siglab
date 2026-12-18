# -*- coding: utf-8 -*-
"""
SigLab：数字签名算法教学演示与评测程序（课程设计原创实现）
====================================================================
模块：
  1. SM3 密码杂凑算法（GB/T 32905-2016）
  2. RSA 密钥生成、PKCS#1 v1.5 签名/验签、RSA-PSS 签名/验签（RFC 8017）
  3. SM2 椭圆曲线数字签名算法（GB/T 32918.2-2016）
  4. 功能自检与性能评测脚本
仅依赖 Python 标准库（hashlib、secrets、time、json 等）。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time

# ====================================================================
# 一、SM3 密码杂凑算法（GB/T 32905-2016）
# ====================================================================

_SM3_IV = [
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
]


def _rotl(x: int, k: int) -> int:
    """32 位循环左移 k 位。"""
    k %= 32
    return ((x << k) | (x >> (32 - k))) & 0xFFFFFFFF


def _p0(x: int) -> int:
    return x ^ _rotl(x, 9) ^ _rotl(x, 17)


def _p1(x: int) -> int:
    return x ^ _rotl(x, 15) ^ _rotl(x, 23)


def _sm3_padding(msg: bytes) -> bytes:
    """填充：附加 0x80，补 0 至长度 ≡ 56 (mod 64)，再附 64 位大端比特长度。"""
    bit_len = len(msg) * 8
    pad = b"\x80" + b"\x00" * ((56 - (len(msg) + 1) % 64) % 64)
    return msg + pad + bit_len.to_bytes(8, "big")


def _sm3_compress(v: list[int], block: bytes) -> list[int]:
    """对一个 512 位分组执行压缩函数。"""
    w = [int.from_bytes(block[4 * i: 4 * i + 4], "big") for i in range(16)]
    for j in range(16, 68):
        w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15))
                 ^ _rotl(w[j - 13], 7) ^ w[j - 6])
    w1 = [w[j] ^ w[j + 4] for j in range(64)]

    a, b, c, d, e, f, g, h = v
    for j in range(64):
        if j < 16:
            ff = a ^ b ^ c
            gg = e ^ f ^ g
            tj = 0x79CC4519
        else:
            ff = (a & b) | (a & c) | (b & c)
            gg = (e & f) | (~e & g) & 0xFFFFFFFF
            tj = 0x7A879D8A
        ss1 = _rotl((_rotl(a, 12) + e + _rotl(tj, j)) & 0xFFFFFFFF, 7)
        ss2 = ss1 ^ _rotl(a, 12)
        tt1 = (ff + d + ss2 + w1[j]) & 0xFFFFFFFF
        tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
        d, c, b, a = c, _rotl(b, 9), a, tt1
        h, g, f, e = g, _rotl(f, 19), e, _p0(tt2)
    return [x ^ y for x, y in zip(v, (a, b, c, d, e, f, g, h))]


def sm3_hash(msg: bytes) -> bytes:
    """返回 256 位（32 字节）杂凑值。"""
    v = _SM3_IV[:]
    data = _sm3_padding(msg)
    for i in range(0, len(data), 64):
        v = _sm3_compress(v, data[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in v)


def sm3_hex(msg: bytes) -> str:
    return sm3_hash(msg).hex()


# ====================================================================
# 二、RSA 签名（RFC 8017：PKCS #1 v2.2）
# ====================================================================

# SHA-256 的 DigestInfo 前缀（RFC 8017 9.2 注 1）
_SHA256_DIGEST_INFO = bytes.fromhex(
    "3031300d060960864801650304020105000420")


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin 素性检测（对 64 位以内先做小素数试除）。"""
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2          # a ∈ [2, n-2]
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    """生成指定位长的随机素数（最高两位置 1，保证乘积位长稳定）。"""
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_probable_prime(cand):
            return cand


def rsa_generate_keypair(bits: int = 2048, e: int = 65537):
    """生成 (n, e, d) 以及 CRT 参数；本系统仅保存 n/e/d。"""
    while True:
        p = gen_prime(bits // 2)
        q = gen_prime(bits - bits // 2)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if n.bit_length() == bits and __import__("math").gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return {"n": n, "e": e, "d": d, "bits": bits}


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    """RFC 8017 附录 B.2.1 掩码生成函数 MGF1（杂凑算法为 SHA-256）。"""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def rsa_sign_pkcs1_v15(key: dict, msg: bytes) -> bytes:
    """RSASSA-PKCS1-v1_5：EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo。"""
    k = (key["n"].bit_length() + 7) // 8
    t = _SHA256_DIGEST_INFO + hashlib.sha256(msg).digest()
    if k < len(t) + 11:
        raise ValueError("密钥长度不足")
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    s = pow(int.from_bytes(em, "big"), key["d"], key["n"])
    return s.to_bytes(k, "big")


def rsa_verify_pkcs1_v15(key: dict, msg: bytes, sig: bytes) -> bool:
    k = (key["n"].bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= key["n"]:
        return False
    em = pow(s, key["e"], key["n"]).to_bytes(k, "big")
    t = _SHA256_DIGEST_INFO + hashlib.sha256(msg).digest()
    expect = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expect)


def _pss_encode(msg_hash: bytes, em_bits: int, salt: bytes) -> bytes:
    """EMSA-PSS-ENCODE（RFC 8017 9.1.1），杂凑算法与 MGF 均为 SHA-256。"""
    h_len, s_len = 32, len(salt)
    em_len = (em_bits + 7) // 8
    m_prime = b"\x00" * 8 + msg_hash + salt
    h = hashlib.sha256(m_prime).digest()
    ps = b"\x00" * (em_len - s_len - h_len - 2)
    db = ps + b"\x01" + salt
    db_mask = _mgf1_sha256(h, em_len - h_len - 1)
    masked_db = bytes(x ^ y for x, y in zip(db, db_mask))
    # 将最左边 8*emLen - emBits 个比特清零
    zero_bits = 8 * em_len - em_bits
    masked_db = bytes([masked_db[0] & (0xFF >> zero_bits)]) + masked_db[1:]
    return masked_db + h + b"\xbc"


def _pss_verify(msg_hash: bytes, em_bits: int, em: bytes, s_len: int = 32) -> bool:
    """EMSA-PSS-VERIFY（RFC 8017 9.1.2）。"""
    h_len = 32
    em_len = (em_bits + 7) // 8
    if len(em) != em_len or em[-1] != 0xBC:
        return False
    zero_bits = 8 * em_len - em_bits
    if em[0] & (0xFF << (8 - zero_bits) & 0xFF):
        return False
    masked_db = em[:em_len - h_len - 1]
    h = em[em_len - h_len - 1:em_len - 1]
    db_mask = _mgf1_sha256(h, em_len - h_len - 1)
    db = bytes(x ^ y for x, y in zip(masked_db, db_mask))
    db = bytes([db[0] & (0xFF >> zero_bits)]) + db[1:]
    idx = em_len - h_len - s_len - 2
    if idx < 0 or any(b != 0 for b in db[:idx]) or db[idx] != 0x01:
        return False
    salt = db[-s_len:] if s_len else b""
    h_prime = hashlib.sha256(b"\x00" * 8 + msg_hash + salt).digest()
    return hmac.compare_digest(h, h_prime)


def rsa_sign_pss(key: dict, msg: bytes, salt_len: int = 32) -> bytes:
    """RSASSA-PSS 签名，返回值长度 = 模长字节数。"""
    k = (key["n"].bit_length() + 7) // 8
    em_bits = key["n"].bit_length() - 1
    msg_hash = hashlib.sha256(msg).digest()
    salt = secrets.token_bytes(salt_len)
    em = _pss_encode(msg_hash, em_bits, salt)
    s = pow(int.from_bytes(em, "big"), key["d"], key["n"])
    return s.to_bytes(k, "big")


def rsa_verify_pss(key: dict, msg: bytes, sig: bytes, salt_len: int = 32) -> bool:
    k = (key["n"].bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= key["n"]:
        return False
    em_bits = key["n"].bit_length() - 1
    em = pow(s, key["e"], key["n"]).to_bytes(k, "big")
    return _pss_verify(hashlib.sha256(msg).digest(), em_bits, em, salt_len)


# ====================================================================
# 三、SM2 数字签名算法（GB/T 32918.2-2016，sm2p256v1 推荐曲线）
# ====================================================================

SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
SM2_A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0


def _ec_add(p, q):
    """椭圆曲线仿射坐标点加（y^2 = x^3 + ax + b mod p），None 表示无穷远点。"""
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % SM2_P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 + SM2_A) * pow(2 * y1, -1, SM2_P) % SM2_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, SM2_P) % SM2_P
    x3 = (lam * lam - x1 - x2) % SM2_P
    y3 = (lam * (x1 - x3) - y1) % SM2_P
    return (x3, y3)


def _ec_mul(k: int, p):
    """标量乘法（二进制展开），k 为负时按 -P 处理。"""
    if k < 0:
        k, p = -k, (p[0], (-p[1]) % SM2_P)
    r = None
    addend = p
    while k:
        if k & 1:
            r = _ec_add(r, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return r


def sm2_generate_keypair():
    """返回 (d, P)：d ∈ [1, n-2]，P = [d]G。"""
    d = secrets.randbelow(SM2_N - 2) + 1
    return {"d": d, "P": _ec_mul(d, (SM2_GX, SM2_GY))}


def _sm2_za(user_id: bytes, pub) -> bytes:
    """杂凑值 ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA)。"""
    entl = (len(user_id) * 8).to_bytes(2, "big")
    data = (entl + user_id
            + SM2_A.to_bytes(32, "big") + SM2_B.to_bytes(32, "big")
            + SM2_GX.to_bytes(32, "big") + SM2_GY.to_bytes(32, "big")
            + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))
    return sm3_hash(data)


def sm2_sign(key: dict, msg: bytes, user_id: bytes = b"1234567812345678") -> bytes:
    """SM2 签名，返回 64 字节的 r || s。"""
    d, pub = key["d"], key["P"]
    e = int.from_bytes(sm3_hash(_sm2_za(user_id, pub) + msg), "big")
    while True:
        k = secrets.randbelow(SM2_N - 1) + 1
        x1, _ = _ec_mul(k, (SM2_GX, SM2_GY))
        r = (e + x1) % SM2_N
        if r == 0 or r + k == SM2_N:
            continue
        s = pow(1 + d, -1, SM2_N) * (k - r * d) % SM2_N
        if s == 0:
            continue
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sm2_verify(pub, msg: bytes, sig: bytes, user_id: bytes = b"1234567812345678") -> bool:
    """SM2 验签，输入公钥点 pub 与 64 字节签名。"""
    if len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < SM2_N and 1 <= s < SM2_N):
        return False
    e = int.from_bytes(sm3_hash(_sm2_za(user_id, pub) + msg), "big")
    t = (r + s) % SM2_N
    if t == 0:
        return False
    point = _ec_add(_ec_mul(s, (SM2_GX, SM2_GY)), _ec_mul(t, pub))
    if point is None:
        return False
    return (e + point[0]) % SM2_N == r


# ====================================================================
# 四、自检与性能评测
# ====================================================================

def selftest() -> None:
    # SM3 标准测试向量
    assert sm3_hex(b"abc") == \
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    assert sm3_hex(b"abcd" * 16) == \
        "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
    # RSA-PSS / PKCS1 v1.5 往返
    key = rsa_generate_keypair(1024)
    msg = "河北金融学院".encode()
    for sign, verify in ((rsa_sign_pss, rsa_verify_pss),
                         (rsa_sign_pkcs1_v15, rsa_verify_pkcs1_v15)):
        sig = sign(key, msg)
        assert verify(key, msg, sig)
        assert not verify(key, msg + b"!", sig)
        bad = bytearray(sig)
        bad[-1] ^= 0x01
        assert not verify(key, msg, bytes(bad))
    # SM2 往返
    kp = sm2_generate_keypair()
    sig = sm2_sign(kp, msg)
    assert sm2_verify(kp["P"], msg, sig)
    assert not sm2_verify(kp["P"], msg + b"!", sig)
    assert not sm2_verify(sm2_generate_keypair()["P"], msg, sig)
    print("自检通过：SM3 标准向量、RSA-PSS、RSASSA-PKCS1-v1_5、SM2 签名与验签均正常")


def _bench(fn, iters: int):
    """返回单次平均耗时（毫秒）。"""
    t0 = time.perf_counter()
    for _ in range(iters):
        fn()
    return (time.perf_counter() - t0) * 1000 / iters


def benchmark() -> dict:
    msg = ("河北金融学院2026年《信息安全概论》课程设计：数字签名算法性能测试消息。" * 8).encode()
    results = {"message_bytes": len(msg), "algorithms": []}

    rsa_plan = [(1024, 20, 5), (2048, 20, 3), (3072, 10, 2)]
    for bits, sign_iter, key_iter in rsa_plan:
        keys = [rsa_generate_keypair(bits) for _ in range(key_iter)]
        keygen_ms = _bench(lambda: rsa_generate_keypair(bits), key_iter)
        key = keys[0]
        sig_pss = rsa_sign_pss(key, msg)
        sig_v15 = rsa_sign_pkcs1_v15(key, msg)
        sign_pss = _bench(lambda: rsa_sign_pss(key, msg), sign_iter)
        verify_pss = _bench(lambda: rsa_verify_pss(key, msg, sig_pss), 200)
        sign_v15 = _bench(lambda: rsa_sign_pkcs1_v15(key, msg), sign_iter)
        verify_v15 = _bench(lambda: rsa_verify_pkcs1_v15(key, msg, sig_v15), 200)
        results["algorithms"].append({
            "name": f"RSA-{bits}（PSS+SHA-256）", "keygen_ms": keygen_ms,
            "sign_ms": sign_pss, "verify_ms": verify_pss,
            "sig_bytes": len(sig_pss),
            "sign_v15_ms": sign_v15, "verify_v15_ms": verify_v15})
        print("RSA", bits, "done", keygen_ms, sign_pss, verify_pss)

    kp = sm2_generate_keypair()
    sig = sm2_sign(kp, msg)
    sm2_keygen = _bench(sm2_generate_keypair, 20)
    sm2_sign_ms = _bench(lambda: sm2_sign(kp, msg), 20)
    sm2_verify_ms = _bench(lambda: sm2_verify(kp["P"], msg, sig), 200)
    results["algorithms"].append({
        "name": "SM2（sm2p256v1+SM3）", "keygen_ms": sm2_keygen,
        "sign_ms": sm2_sign_ms, "verify_ms": sm2_verify_ms,
        "sig_bytes": len(sig)})
    print("SM2", sm2_keygen, sm2_sign_ms, sm2_verify_ms)
    results["sm3_1kb_ms"] = _bench(lambda: sm3_hash(msg), 200)
    results["sha256_1kb_ms"] = _bench(lambda: hashlib.sha256(msg).digest(), 200)
    results["sm3_1kb_bytes"] = len(msg)
    return results


if __name__ == "__main__":
    selftest()
    res = benchmark()
    with open("results.json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(json.dumps(res, ensure_ascii=False, indent=2))
