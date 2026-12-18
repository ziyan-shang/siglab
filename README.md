# SigLab：数字签名算法原理与实现（纯 Python 标准库）

<p>
  <img alt="python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="deps" src="https://img.shields.io/badge/dependencies-none-brightgreen">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
</p>

SigLab 是《信息安全概论》课程设计项目「数字签名算法的原理与设计」的配套开源实现。
项目**不调用任何第三方密码库**，仅使用 Python 标准库从零实现 SM3 杂凑算法、RSA 密钥生成、
RSASSA-PKCS1-v1_5、RSA-PSS 与 SM2 椭圆曲线数字签名算法，并提供命令行工具、标准测试向量、
性能评测脚本与实验数据，用于直观理解「消息摘要 → 填充编码 → 模幂 / 椭圆曲线运算 → 验签」的完整链路。

- 对应报告：[`docs/report.md`](docs/report.md)（课程设计报告原文，含原理推导、安全性分析与测试结果）
- 使用说明：[`docs/usage.md`](docs/usage.md)
- 实测数据：[`data/results.csv`](data/results.csv) · [`data/results.json`](data/results.json)

---

## 一、特性

| 特性 | 说明 |
|---|---|
| 零依赖 | 仅用 `hashlib`、`hmac`、`secrets`、`argparse` 等标准库，`pip install` 不需要任何包 |
| 四种算法 | SM3（GB/T 32905-2016）、RSA-PSS（RFC 8017 §8）、RSASSA-PKCS1-v1_5（RFC 8017 §9.2）、SM2（GB/T 32918.2-2016） |
| 可验证 | 内置 GB/T 32905-2016 附录 A 的 SM3 标准向量，`selftest` 一条命令完成自检 |
| 可复现 | `bench` 自动测量各算法密钥生成、签名、验签耗时并写出 `results.json` |
| 可教学 | `demo` 子命令分步打印 PSS 编码中间值、SM2 的 ZA 与椭圆曲线点乘中间值 |
| 工程化 | 统一 CLI（7 个子命令 + 交互菜单）、JSON 密钥与签名文件、篡改检测演示 |

## 二、仓库结构

```
siglab/
├── siglab.py                 核心算法库（SM3 / RSA-PSS / PKCS#1 v1.5 / SM2，约 420 行）
├── siglab_cli.py             命令行程序（自检、评测、密钥生成、签名、验签、分步演示）
├── run_demo.bat              Windows 双击启动交互菜单
├── docs/
│   ├── usage.md              软件使用说明（环境、子命令、参数、FAQ）
│   ├── report.md             课程设计报告（原理、设计、测试与结论）
│   └── figures/              报告插图：系统结构、PSS 编码、SM2 流程、性能对比
├── data/
│   ├── results.csv / .json   性能评测原始数据
│   ├── test_vectors.json     SM3 标准向量与各算法样例签名
│   └── sample_run.txt        11 条命令的完整运行记录
└── examples/                 演示密钥、消息、签名与篡改消息样例
```

## 三、快速开始

环境要求：Python 3.10 及以上（Windows / Linux / macOS 均可；实验环境为 Python 3.13）。

```bash
git clone https://github.com/<your-name>/siglab.git
cd siglab

python siglab_cli.py selftest              # 1. 功能自检（SM3 标准向量 + 四种算法）
python siglab_cli.py demo --alg sm2        # 2. 分步演示 SM2 签名中间值
python siglab_cli.py bench                 # 3. 性能评测，生成 results.json
```

一次完整的密钥生成 → 签名 → 验签：

```bash
python siglab_cli.py keygen --alg sm2 --out sm2.key.json
python siglab_cli.py sign   --alg sm2 --key sm2.key.json --in examples/msg.txt --out msg.sm2.sig
python siglab_cli.py verify --alg sm2 --key sm2.key.json --in examples/msg.txt --sig msg.sm2.sig
```

输出示例（SM2 验签通过）：

```
[验签] 算法：SM2（sm2p256v1 + SM3）
[结果] 验签通过：签名与消息、公钥匹配
```

把 `examples/msg.txt` 换成 `examples/msg_tampered.txt` 再验签，输出「验签失败：签名与消息不匹配」，
用于演示签名对消息完整性的保护。

### 子命令一览

| 子命令 | 作用 | 常用参数 |
|---|---|---|
| `selftest` | 功能自检 | 无 |
| `bench` | 性能评测并写出 `results.json` | `--out` |
| `keygen` | 生成密钥对并保存为 JSON | `--alg pss/v15/sm2`、`--out` |
| `sign` | 对文件签名 | `--alg`、`--key`、`--in`、`--out` |
| `verify` | 验证签名 | `--alg`、`--key`、`--in`、`--sig` |
| `demo` | 分步演示算法中间值 | `--alg pss/v15/sm2` |
| （无参数） | 进入中文交互菜单 | — |

完整参数与示例见 [`docs/usage.md`](docs/usage.md)。

## 四、作为库调用

```python
import siglab

# SM3 杂凑（GB/T 32905-2016 标准向量）
assert siglab.sm3_hex(b"abc") == \
    "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"

# RSA-2048 + PSS（SHA-256，盐长 32 字节）
kp = siglab.rsa_generate_keypair(2048)
sig = siglab.rsa_sign_pss(kp, b"hello siglab")
assert siglab.rsa_verify_pss(kp, b"hello siglab", sig) is True
assert siglab.rsa_verify_pss(kp, b"hello sigLab", sig) is False

# SM2（默认用户标识 "1234567812345678"）
skp = siglab.sm2_generate_keypair()
sig2 = siglab.sm2_sign(skp, b"hello siglab")
assert siglab.sm2_verify(skp["public"], b"hello siglab", sig2) is True
```

## 五、实测性能

实验环境：Intel 12 代酷睿 i5（4 核 8 线程）、16 GB 内存、Windows 11、Python 3.11。
每项取多次运行的平均值，完整数据见 [`data/results.csv`](data/results.csv)。

| 算法 | 密钥生成 (ms) | 签名 (ms) | 验签 (ms) | 签名长度 (B) |
|---|---:|---:|---:|---:|
| RSA-1024 + PSS（SHA-256） | 78.19 | 2.39 | 0.042 | 128 |
| RSA-2048 + PSS（SHA-256） | 710.36 | 17.91 | 0.143 | 256 |
| RSA-3072 + PSS（SHA-256） | 2692.36 | 55.88 | 0.291 | 384 |
| SM2（sm2p256v1 + SM3） | 4.59 | 7.07 | 11.84 | 64 |

![不同算法签名与验签平均耗时对比](docs/figures/fig5_perf.png)

结论要点：

1. **签名速度**：RSA 验签（小指数 65537）远快于签名，SM2 相反——签名只需一次点乘，验签需要两次；
2. **密钥生成**：SM2 仅需约 4.6 ms，RSA-2048 需要约 710 ms，差距约 155 倍（素性搜索与 Miller-Rabin 检验的开销）；
3. **签名长度**：SM2 签名固定 64 字节（r‖s），RSA-2048 为 256 字节，在证书链、物联网等带宽受限场景中 SM2 更具优势；
4. **同等安全强度**：RSA-3072 与 SM2（256 位椭圆曲线）均对应约 128 位安全强度，而 SM2 的签名耗时约为 RSA-3072 的 1/8。

## 六、设计要点

- **SM3**：迭代压缩结构，消息填充 `1‖0*‖64 位长度`，压缩函数 64 轮，含 P0、P1 置换与布尔函数 FF、GG；
- **RSA-PSS**：`EM = maskedDB ‖ H ‖ 0xBC`，MGF1 基于 SHA-256，`emBits = modBits − 1`，盐长 32 字节，验证时用 `hmac.compare_digest` 做常数时间比较；
- **RSASSA-PKCS1-v1_5**：按 RFC 8017 构造 `DigestInfo`（DER 编码的算法标识 + 摘要）后再做 0x00‖0x01‖0xFF…‖0x00 填充；
- **SM2**：`ZA = SM3(ENTL ‖ ID ‖ a ‖ b ‖ xG ‖ yG ‖ xA ‖ yA)`，预处理 `e = SM3(ZA ‖ M)`，签名 `r = (e + x1) mod n`、`s = ((1 + dA)^(-1) · (k − r·dA)) mod n`，验签用 `t = (r + s) mod n` 与点 `sG + tP`；
- **密钥生成**：RSA 采用 `secrets` 随机源 + 40 轮 Miller-Rabin 概率素性检验，SM2 私钥在 `[1, n−2]` 内均匀随机。

算法流程与公式推导详见 [`docs/report.md`](docs/report.md) 及插图：
[系统结构](docs/figures/fig3_arch.png) ·
[PSS 编码](docs/figures/fig4_pss.png) ·
[SM2 流程](docs/figures/fig4_sm2.png)。

## 七、测试与数据

| 测试类别 | 内容 | 结果 |
|---|---|---|
| 标准向量 | GB/T 32905-2016 附录 A 两条 SM3 向量 | 2/2 通过 |
| 功能测试 | 三种方案的签名 / 验签 / 篡改检测 / 密钥导入导出 | 全部通过 |
| 安全测试 | 篡改消息、篡改签名、错误公钥、错误用户标识、跨算法混用等 17 项用例 | 全部符合预期 |
| 性能评测 | RSA-1024/2048/3072 + SM2 密钥生成、签名、验签 | 见上表 |

复现方式：`python siglab_cli.py selftest`、`python siglab_cli.py bench`；
逐条命令输出见 [`data/sample_run.txt`](data/sample_run.txt)。

## 八、已知限制

- 本项目面向**教学与原理验证**，未做侧信道防护（例如大整数模幂、椭圆曲线点运算不是恒定时间实现），**不得用于生产环境**；
- 私钥以 JSON 明文保存，仅用于演示流程；真实系统应使用加密密钥库、硬件密码模块或系统密钥链；
- `siglab.py` 中椭圆曲线点运算采用仿射坐标直接求逆，性能远低于 Jacobian 坐标优化实现；
- 仅实现签名方案本身，未覆盖完整 SM2 密钥交换与公钥加密部分。

## 九、许可证

代码以 [MIT License](LICENSE) 发布；文档与插图采用 CC BY 4.0。
测试用密钥均为一次性演示密钥，不关联任何真实身份或资产。

## 作者

**尚子焱** · 河北金融学院 信息与人工智能学院 · 信息安全专业一班（学号 20261204041029）
