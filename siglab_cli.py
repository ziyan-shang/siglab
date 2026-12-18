# -*- coding: utf-8 -*-
"""
SigLab 命令行应用程序（《信息安全概论》课程设计配套程序）
====================================================================
依赖：仅 Python 3.8+ 标准库；核心算法位于同目录 siglab.py。

用法示例：
  python siglab_cli.py                          # 无参数：进入交互式菜单
  python siglab_cli.py selftest                 # 运行功能自检
  python siglab_cli.py bench                    # 运行性能评测，写出 results.json
  python siglab_cli.py keygen --alg sm2 --out sm2.key.json
  python siglab_cli.py sign   --alg sm2 --key sm2.key.json --in msg.txt --out msg.sig
  python siglab_cli.py verify --alg sm2 --key sm2.key.json --in msg.txt --sig msg.sig
  python siglab_cli.py demo   --alg pss         # 分步演示 PSS 编码中间值
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time

import siglab

ENCODING = "utf-8"
DEFAULT_ID = b"1234567812345678"          # GB/T 32918.2 推荐的默认用户标识
ALG_TITLE = {"pss": "RSA-PSS（SHA-256）", "v15": "RSASSA-PKCS1-v1_5（SHA-256）",
             "sm2": "SM2（sm2p256v1 + SM3）"}
RSA_PLAN = {"rsa1024": 1024, "rsa2048": 2048, "rsa3072": 3072}


# --------------------------------------------------------------------
# 工具函数
# --------------------------------------------------------------------

def brief(data: bytes, head: int = 12, tail: int = 6) -> str:
    """十六进制缩略显示：保留首尾各若干字节，便于观察中间值。"""
    hx = data.hex()
    if len(hx) <= 2 * (head + tail) + 8:
        return hx
    return "%s ... %s  (共 %d 字节)" % (hx[: 2 * head], hx[-2 * tail:], len(data))


def read_bytes(path: str) -> bytes:
    if not os.path.exists(path):
        raise SystemExit("错误：找不到文件 %s" % path)
    with open(path, "rb") as f:
        return f.read()


def write_bytes(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)


def fingerprint(alg: str, key: dict) -> str:
    """公钥指纹：对公钥编码做 SM3，取前 8 字节分组显示。"""
    if alg == "RSA":
        kbytes = (key["n"].bit_length() + 7) // 8
        enc = b"RSA" + key["n"].to_bytes(kbytes, "big") + key["e"].to_bytes(4, "big")
    else:
        enc = (b"SM2" + key["P"][0].to_bytes(32, "big")
               + key["P"][1].to_bytes(32, "big"))
    h = siglab.sm3_hash(enc).hex()
    return ":".join(h[i:i + 4] for i in range(0, 16, 4)).upper()


# --------------------------------------------------------------------
# 密钥读写
# --------------------------------------------------------------------

def save_key(alg: str, key: dict, path: str) -> None:
    if alg == "RSA":
        obj = {"alg": "RSA", "bits": key["bits"], "e": "%x" % key["e"],
               "n": "%x" % key["n"], "d": "%x" % key["d"]}
    else:
        obj = {"alg": "SM2", "curve": "sm2p256v1", "d": "%064x" % key["d"],
               "P": {"x": "%064x" % key["P"][0], "y": "%064x" % key["P"][1]}}
    with open(path, "w", encoding=ENCODING) as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def load_key(path: str):
    """读取密钥文件，返回 (类型, siglab 可直接使用的密钥字典)。"""
    if not os.path.exists(path):
        raise SystemExit("错误：找不到密钥文件 %s" % path)
    with open(path, encoding=ENCODING) as f:
        obj = json.load(f)
    if obj.get("alg") == "RSA":
        return "RSA", {"n": int(obj["n"], 16), "e": int(obj["e"], 16),
                       "d": int(obj["d"], 16), "bits": obj.get("bits", 2048)}
    if obj.get("alg") == "SM2":
        return "SM2", {"d": int(obj["d"], 16),
                       "P": (int(obj["P"]["x"], 16), int(obj["P"]["y"], 16))}
    raise SystemExit("错误：无法识别的密钥文件格式（缺少 alg 字段）")


def make_keypair(alg: str):
    if alg in RSA_PLAN:
        return "RSA", siglab.rsa_generate_keypair(RSA_PLAN[alg])
    if alg == "sm2":
        return "SM2", siglab.sm2_generate_keypair()
    raise SystemExit("错误：未知算法 %s（可选 rsa1024 / rsa2048 / rsa3072 / sm2）" % alg)


# --------------------------------------------------------------------
# 签名 / 验签统一入口
# --------------------------------------------------------------------

def do_sign(alg: str, kind: str, key: dict, msg: bytes, user_id: bytes) -> bytes:
    if alg in ("pss", "v15"):
        if kind != "RSA":
            raise SystemExit("错误：算法 %s 需要 RSA 密钥，当前密钥类型为 %s" % (alg, kind))
        signer = siglab.rsa_sign_pss if alg == "pss" else siglab.rsa_sign_pkcs1_v15
        return signer(key, msg)
    if kind != "SM2":
        raise SystemExit("错误：算法 sm2 需要 SM2 密钥，当前密钥类型为 %s" % kind)
    return siglab.sm2_sign(key, msg, user_id)


def do_verify(alg: str, kind: str, key: dict, msg: bytes, sig: bytes,
              user_id: bytes) -> bool:
    if alg in ("pss", "v15"):
        if kind != "RSA":
            raise SystemExit("错误：算法 %s 需要 RSA 密钥，当前密钥类型为 %s" % (alg, kind))
        verifier = siglab.rsa_verify_pss if alg == "pss" else siglab.rsa_verify_pkcs1_v15
        return verifier(key, msg, sig)
    if kind != "SM2":
        raise SystemExit("错误：算法 sm2 需要 SM2 密钥，当前密钥类型为 %s" % kind)
    return siglab.sm2_verify(key["P"], msg, sig, user_id)


# --------------------------------------------------------------------
# 各子命令
# --------------------------------------------------------------------

def cmd_selftest(_args) -> int:
    siglab.selftest()
    return 0


def cmd_bench(args) -> int:
    print("开始性能评测（纯 Python 实现，预计耗时约 1 分钟）……")
    res = siglab.benchmark()
    out = args.out or "results.json"
    with open(out, "w", encoding=ENCODING) as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print("\n%-26s %12s %10s %10s %10s" % ("算法", "密钥生成/ms", "签名/ms", "验签/ms", "签名/B"))
    print("-" * 74)
    for a in res["algorithms"]:
        print("%-26s %12.2f %10.3f %10.3f %10d" % (
            a["name"], a["keygen_ms"], a["sign_ms"], a["verify_ms"], a["sig_bytes"]))
    print("\n消息长度 %d 字节；SM3 %.3f ms，SHA-256 %.4f ms；结果已写入 %s" % (
        res["message_bytes"], res["sm3_1kb_ms"], res["sha256_1kb_ms"], out))
    return 0


def cmd_keygen(args) -> int:
    t0 = time.perf_counter()
    kind, key = make_keypair(args.alg)
    cost = (time.perf_counter() - t0) * 1000
    out = args.out or ("%s.key.json" % args.alg)
    save_key(kind, key, out)
    if kind == "RSA":
        print("已生成 RSA-%d 密钥对，耗时 %.1f ms" % (key["bits"], cost))
        print("  模数位数 : %d bit" % key["n"].bit_length())
        print("  公钥指数 e : %d" % key["e"])
    else:
        print("已生成 SM2 密钥对（sm2p256v1），耗时 %.2f ms" % cost)
        print("  公钥 x   : %s" % brief(key["P"][0].to_bytes(32, "big"), 32, 0))
        print("  公钥 y   : %s" % brief(key["P"][1].to_bytes(32, "big"), 32, 0))
    print("  公钥指纹 : %s" % fingerprint(kind, key))
    print("  密钥文件 : %s（含私钥，请注意保管）" % out)
    return 0


def cmd_sign(args) -> int:
    kind, key = load_key(args.key)
    msg = read_bytes(args.infile)
    user_id = args.id.encode(ENCODING)
    t0 = time.perf_counter()
    sig = do_sign(args.alg, kind, key, msg, user_id)
    cost = (time.perf_counter() - t0) * 1000
    out = args.out or (os.path.splitext(args.infile)[0] + "." + args.alg + ".sig")
    write_bytes(out, sig)
    print("签名算法 : %s" % ALG_TITLE[args.alg])
    print("消息长度 : %d 字节" % len(msg))
    print("签名结果 : %s" % sig.hex())
    print("签名长度 : %d 字节，耗时 %.3f ms" % (len(sig), cost))
    print("已写入   : %s" % out)
    return 0


def cmd_verify(args) -> int:
    kind, key = load_key(args.key)
    msg = read_bytes(args.infile)
    sig = read_bytes(args.sig)
    user_id = args.id.encode(ENCODING)
    ok = do_verify(args.alg, kind, key, msg, sig, user_id)
    print("验签算法 : %s" % ALG_TITLE[args.alg])
    print("消息长度 : %d 字节，签名长度 : %d 字节" % (len(msg), len(sig)))
    print("验签结果 : %s" % ("通过（签名有效）" if ok else "失败（消息或签名被改动，或密钥不匹配）"))
    return 0 if ok else 1


# --------------------------------------------------------------------
# 分步演示：展示签名过程中的中间值
# --------------------------------------------------------------------

def demo_pss(msg: bytes) -> bool:
    key = siglab.rsa_generate_keypair(2048)
    n, e, d = key["n"], key["e"], key["d"]
    k_bytes = (n.bit_length() + 7) // 8
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    print("密钥：RSA-2048，模数 %d 位，emBits = modBits - 1 = %d，emLen = %d 字节"
          % (n.bit_length(), em_bits, em_len))
    msg_hash = hashlib.sha256(msg).digest()
    salt = secrets.token_bytes(32)
    print("\n[1] 消息摘要  mHash = SHA-256(M)")
    print("    M       = %s" % msg.decode(ENCODING, "replace"))
    print("    mHash   = %s" % msg_hash.hex())
    print("\n[2] 随机盐（每次签名不同）")
    print("    salt    = %s" % salt.hex())
    m_prime = b"\x00" * 8 + msg_hash + salt
    h = hashlib.sha256(m_prime).digest()
    print("\n[3] 计算 H = SHA-256(0x00^8 || mHash || salt)")
    print("    H       = %s" % h.hex())
    db = b"\x00" * (em_len - 32 - 32 - 2) + b"\x01" + salt
    print("\n[4] 构造数据块 DB = PS || 0x01 || salt")
    print("    PS 长度 = %d 字节（全 0x00），DB 长度 %d 字节" % (em_len - 32 - 32 - 2, len(db)))
    db_mask = siglab._mgf1_sha256(h, em_len - 32 - 1)
    print("\n[5] 掩码 dbMask = MGF1(H, emLen - hLen - 1)，即对 H||counter 反复做 SHA-256")
    print("    dbMask  = %s" % brief(db_mask))
    masked_db = bytes(x ^ y for x, y in zip(db, db_mask))
    masked_db = bytes([masked_db[0] & 0x7F]) + masked_db[1:]
    em = masked_db + h + b"\xbc"
    print("\n[6] maskedDB = (DB XOR dbMask)，再把最高 1 位清零（因 emBits = 2047）")
    print("    清零后最高字节 = 0x%02X（最高位为 0，保证 EM 数值小于模数 n）" % masked_db[0])
    print("\n[7] 拼接 EM = maskedDB || H || 0xBC，共 %d 字节" % len(em))
    print("    EM 开头 = %s" % em[:12].hex())
    print("    EM 结尾 = %s" % em[-20:].hex())
    s = pow(int.from_bytes(em, "big"), d, n)
    sig = s.to_bytes(k_bytes, "big")
    print("\n[8] RSA 私钥运算  s = EM^d mod n，得到 %d 字节签名" % len(sig))
    print("    s       = %s" % brief(sig))
    ok = siglab._pss_verify(msg_hash, em_bits, em, 32)
    print("\n[9] 用内部函数回验 EM：%s" % ("通过" if ok else "失败"))
    return ok


def demo_v15(msg: bytes) -> bool:
    key = siglab.rsa_generate_keypair(2048)
    n, e, d = key["n"], key["e"], key["d"]
    k_bytes = (n.bit_length() + 7) // 8
    digest = hashlib.sha256(msg).digest()
    t = siglab._SHA256_DIGEST_INFO + digest
    ps_len = k_bytes - len(t) - 3
    em = b"\x00\x01" + b"\xff" * ps_len + b"\x00" + t
    print("密钥：RSA-2048，k = %d 字节" % k_bytes)
    print("\n[1] 消息摘要  Digest = SHA-256(M)")
    print("    Digest   = %s" % digest.hex())
    print("\n[2] 摘要信息 DigestInfo = 算法标识前缀 || Digest")
    print("    前缀     = %s" % siglab._SHA256_DIGEST_INFO.hex())
    print("    DigestInfo 长度 = %d 字节" % len(t))
    print("\n[3] 填充：EM = 0x00 || 0x01 || PS || 0x00 || DigestInfo")
    print("    PS 为 %d 个 0xFF 字节（k - len(DigestInfo) - 3 = %d）" % (ps_len, ps_len))
    print("    EM 开头 = %s" % em[:10].hex())
    print("    EM 结尾 = %s" % em[-40:].hex())
    s = pow(int.from_bytes(em, "big"), d, n)
    sig = s.to_bytes(k_bytes, "big")
    print("\n[4] 私钥运算 s = EM^d mod n，得到 %d 字节签名" % len(sig))
    print("    s       = %s" % brief(sig))
    ok = siglab.rsa_verify_pkcs1_v15(key, msg, sig)
    print("\n[5] 公钥恢复并逐字节比较：%s（相同消息再次签名结果完全一致）" % ("通过" if ok else "失败"))
    return ok


def demo_sm2(msg: bytes) -> bool:
    kp = siglab.sm2_generate_keypair()
    d, pub = kp["d"], kp["P"]
    n = siglab.SM2_N
    g = (siglab.SM2_GX, siglab.SM2_GY)
    print("密钥：sm2p256v1 曲线，私钥 d 为 256 位随机数，公钥 P = [d]G")
    print("  公钥 x = %s" % "%064x" % pub[0])
    print("  公钥 y = %s" % "%064x" % pub[1])
    za = siglab._sm2_za(DEFAULT_ID, pub)
    e = int.from_bytes(siglab.sm3_hash(za + msg), "big")
    print("\n[1] 预先计算 ZA = SM3(ENTL || ID || a || b || xG || yG || xA || yA)")
    print("    ID = \"%s\"（%d 字节，ENTL = %d 位）" % (
        DEFAULT_ID.decode(ENCODING), len(DEFAULT_ID), len(DEFAULT_ID) * 8))
    print("    ZA = %s" % za.hex())
    print("\n[2] 计算摘要 e = SM3(ZA || M)")
    print("    e  = %064x" % e)
    k = secrets.randbelow(n - 1) + 1
    x1, y1 = siglab._ec_mul(k, g)
    r = (e + x1) % n
    s = pow(1 + d, -1, n) * (k - r * d) % n
    print("\n[3] 取随机数 k（每次签名不同），计算椭圆曲线点 (x1, y1) = [k]G")
    print("    x1 = %064x" % x1)
    print("    y1 = %064x" % y1)
    print("\n[4] 计算 r = (e + x1) mod n")
    print("    r  = %064x" % r)
    print("\n[5] 计算 s = ((1 + d)^(-1) * (k - r*d)) mod n")
    print("    s  = %064x" % s)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    print("\n[6] 签名 σ = r || s，共 %d 字节" % len(sig))
    print("    σ  = %s" % sig.hex())
    t = (r + s) % n
    p1 = siglab._ec_mul(s, g)
    p2 = siglab._ec_mul(t, pub)
    point = siglab._ec_add(p1, p2)
    ok = point is not None and (e + point[0]) % n == r
    print("\n[7] 验签：t = r + s，计算点 [s]G + [t]P")
    print("    x1' = %064x" % (point[0] if point else 0))
    print("    (e + x1') mod n = r ？%s" % ("成立，验签通过" if ok else "不成立，验签失败"))
    return ok


DEMOS = {"pss": demo_pss, "v15": demo_v15, "sm2": demo_sm2}


def cmd_demo(args) -> int:
    if args.infile:
        msg = read_bytes(args.infile)
    else:
        msg = "河北金融学院2026年课程设计：数字签名分步演示消息".encode(ENCODING)
    print("=" * 68)
    print(" SigLab 分步演示：%s" % ALG_TITLE[args.alg])
    print("=" * 68)
    ok = DEMOS[args.alg](msg)
    print("\n演示结论：%s" % ("签名过程与验签条件全部成立" if ok else "出现异常，请检查"))
    return 0 if ok else 1


# --------------------------------------------------------------------
# 交互式菜单
# --------------------------------------------------------------------

MENU = """
+------+----------------------------------------------+
| 编号 | 功能                                          |
+------+----------------------------------------------+
|  1   | 功能自检（SM3 标准向量、RSA-PSS、v1.5、SM2）  |
|  2   | 性能评测（生成 results.json）                 |
|  3   | 生成密钥对（rsa2048 / rsa3072 / sm2）         |
|  4   | 对消息文件签名                                |
|  5   | 验证签名                                      |
|  6   | 分步演示签名过程（pss / v15 / sm2）           |
|  0   | 退出                                          |
+------+----------------------------------------------+"""


def interactive() -> int:
    print("=" * 68)
    print(" SigLab 数字签名算法演示程序（《信息安全概论》课程设计）")
    print("=" * 68)
    while True:
        print(MENU)
        try:
            choice = input("请选择功能编号：").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        try:
            if choice in ("0", "q", "exit"):
                print("程序结束。")
                return 0
            if choice == "1":
                cmd_selftest(None)
            elif choice == "2":
                cmd_bench(argparse.Namespace(out=None))
            elif choice == "3":
                alg = input("算法（rsa2048/rsa3072/sm2，直接回车默认 rsa2048）：").strip().lower() or "rsa2048"
                cmd_keygen(argparse.Namespace(alg=alg, out=None))
            elif choice == "4":
                alg = input("签名算法（pss/v15/sm2，直接回车默认 sm2）：").strip().lower() or "sm2"
                key = input("密钥文件路径：").strip()
                msg = input("消息文件路径：").strip()
                cmd_sign(argparse.Namespace(alg=alg, key=key, infile=msg, out=None, id=DEFAULT_ID.decode()))
            elif choice == "5":
                alg = input("签名算法（pss/v15/sm2，直接回车默认 sm2）：").strip().lower() or "sm2"
                key = input("密钥文件路径：").strip()
                msg = input("消息文件路径：").strip()
                sig = input("签名文件路径：").strip()
                cmd_verify(argparse.Namespace(alg=alg, key=key, infile=msg, sig=sig, id=DEFAULT_ID.decode()))
            elif choice == "6":
                alg = input("演示算法（pss/v15/sm2，直接回车默认 sm2）：").strip().lower() or "sm2"
                cmd_demo(argparse.Namespace(alg=alg, infile=None))
            else:
                print("无效的编号，请重新输入。")
        except SystemExit as exc:
            # 子命令以 SystemExit 报错时不让菜单退出
            if exc.code not in (0, None):
                print(exc.code if isinstance(exc.code, str) else "")
        print()


# --------------------------------------------------------------------
# 参数解析
# --------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="siglab_cli.py",
        description="SigLab：数字签名算法演示与评测程序（SM3 / RSA-PSS / PKCS#1 v1.5 / SM2）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="不带任何参数运行本程序将进入交互式菜单。")
    sub = p.add_subparsers(dest="cmd", metavar="命令")

    sub.add_parser("menu", help="进入交互式菜单")

    sub.add_parser("selftest", help="运行功能自检")

    b = sub.add_parser("bench", help="运行性能评测并写出 results.json")
    b.add_argument("--out", help="评测结果输出路径（默认 results.json）")

    kg = sub.add_parser("keygen", help="生成密钥对")
    kg.add_argument("--alg", default="rsa2048", choices=["rsa1024", "rsa2048", "rsa3072", "sm2"])
    kg.add_argument("--out", help="密钥文件路径（默认 <alg>.key.json）")

    for name, help_text in (("sign", "对消息文件签名"), ("verify", "验证签名")):
        s = sub.add_parser(name, help=help_text)
        s.add_argument("--alg", default="sm2", choices=["pss", "v15", "sm2"])
        s.add_argument("--key", required=True, help="密钥文件路径")
        s.add_argument("--in", dest="infile", required=True, help="消息文件路径")
        s.add_argument("--id", default=DEFAULT_ID.decode(), help="SM2 用户标识（默认 1234567812345678）")
        if name == "sign":
            s.add_argument("--out", help="签名输出路径（默认 <消息名>.<alg>.sig）")
        else:
            s.add_argument("--sig", required=True, help="签名文件路径")

    d = sub.add_parser("demo", help="分步演示签名过程与中间值")
    d.add_argument("--alg", default="sm2", choices=["pss", "v15", "sm2"])
    d.add_argument("--in", dest="infile", help="消息文件路径（默认使用内置演示消息）")
    return p


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return interactive()
    args = build_parser().parse_args(argv)
    handlers = {"menu": lambda _a: interactive(), "selftest": cmd_selftest,
                "bench": cmd_bench, "keygen": cmd_keygen, "sign": cmd_sign,
                "verify": cmd_verify, "demo": cmd_demo}
    return handlers[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
