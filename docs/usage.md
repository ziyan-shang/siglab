# SigLab 软件使用说明

《信息安全概论》课程设计配套程序 —— 数字签名算法的原理与设计
作者：尚子焱（河北金融学院 信息与人工智能学院 信息安全专业一班，学号 20261204041029）

## 一、运行环境

| 项目 | 要求 |
|---|---|
| 操作系统 | Windows 10/11（Linux、macOS 亦可运行，命令相同） |
| Python | 3.10 及以上（实验环境 Python 3.13）；无任何第三方库依赖，仅用标准库（hashlib、hmac、secrets、time、json、argparse 等） |
| 硬件 | 普通 x86-64 电脑即可；性能评测数据在 Intel 平台 Windows 环境实测 |
| 安装步骤 | 安装 Python 官方发行版（安装时勾选 “Add Python to PATH”），无需 `pip install` |

实验用机：Intel 12 代酷睿 i5 处理器（4 核 8 线程）、16 GB 内存、Windows 11、Python 3.13。

## 二、目录组成

```
其他材料_数字签名算法_尚子焱_20261204041029/
├── 01_源代码/
│   ├── siglab.py            核心算法库（SM3、RSA-PSS、PKCS#1 v1.5、SM2，约 420 行）
│   ├── siglab_cli.py        命令行交互程序（菜单、自检、评测、签名验签、分步演示）
│   ├── figures.py           报告图 3-1 至图 5-1 的生成脚本（需 Pillow、matplotlib）
│   └── run_demo.bat         Windows 下双击启动交互式菜单
├── 02_设计图/               报告全部 7 幅插图的 PNG 原图（300 dpi，文件名含图号与图题）
├── 03_实验数据/
│   ├── results.json         性能评测原始数据（程序自动写出）
│   ├── results.csv          评测数据的表格形式（可直接用 Excel 打开）
│   ├── 测试向量与样例.json   SM3 标准向量、各算法样例签名与验签结果
│   ├── 样例运行记录.txt      全部子命令的实际运行输出（含命令、结果、退出码）
│   └── 样例输入输出/        统一消息 msg.txt、篡改消息、三份签名文件与两把样例密钥
└── 04_软件使用说明/
    └── 软件使用说明.md      本文件
```

## 三、快速开始

方式 A（推荐）：双击 `01_源代码\run_demo.bat`，出现菜单后输入编号选择功能。

方式 B：在 `01_源代码` 目录打开终端，依次执行：

```bash
python siglab_cli.py selftest          # 1. 功能自检（SM3 标准向量 + 四种算法）
python siglab_cli.py demo --alg sm2     # 2. 分步查看 SM2 签名中间值
python siglab_cli.py bench             # 3. 性能评测，生成 results.json
```

三种 RSA/SM2 方案的签名、验签完整流程：

```bash
python siglab_cli.py keygen --alg sm2 --out sm2.key.json
python siglab_cli.py sign   --alg sm2 --key sm2.key.json --in msg.txt --out msg.sm2.sig
python siglab_cli.py verify --alg sm2 --key sm2.key.json --in msg.txt --sig msg.sm2.sig
```

## 四、子命令一览

| 子命令 | 作用 | 主要参数 |
|---|---|---|
| `menu`（或缺省） | 进入交互式菜单 | 无 |
| `selftest` | 自检：SM3 标准向量、RSA-PSS、v1.5、SM2 签名与验签 | 无 |
| `bench` | 性能评测：RSA-1024/2048/3072 与 SM2 的密钥生成、签名、验签、签名长度 | `--out` 输出路径 |
| `keygen` | 生成密钥对并写成 JSON | `--alg {rsa1024,rsa2048,rsa3072,sm2}` `--out` |
| `sign` | 对文件签名 | `--alg {pss,v15,sm2}` `--key` `--in` `[--id]` `--out` |
| `verify` | 验证签名，通过退出码 0，失败退出码 1 | `--alg` `--key` `--in` `--sig` `[--id]` |
| `demo` | 分步打印签名过程的中间值（盐、掩码、r、s 等） | `--alg {pss,v15,sm2}` `[--in]` |

说明：`--id` 为 SM2 用户标识，默认 `1234567812345678`（GB/T 32918.2 推荐默认值）；`verify` 使用不同 ID 或不同公钥都会验签失败。

## 五、运行结果示例

自检：

```
自检通过：SM3 标准向量、RSA-PSS、RSASSA-PKCS1-v1_5、SM2 签名与验签均正常
```

SM2 签名与验签（实际截取，完整记录见 `03_实验数据/样例运行记录.txt`）：

```
> python siglab_cli.py sign --alg sm2 --key sm2.key.json --in msg.txt --out msg.sm2.sig
签名算法 : SM2（sm2p256v1 + SM3）
消息长度 : 122 字节
签名结果 : 5290dde2…（此处为节选，完整 64 字节见 msg.sm2.sig）
签名长度 : 64 字节，耗时 17.076 ms
已写入   : msg.sm2.sig
[退出码 0]

> python siglab_cli.py verify --alg sm2 --key sm2.key.json --in msg.txt --sig msg.sm2.sig
验签结果 : 通过（签名有效）
[退出码 0]
```

篡改消息 `msg_tampered.txt`、更换公钥、变更用户标识等异常情形下，`verify` 输出 `失败（消息或签名被改动，或密钥不匹配）` 并返回退出码 1。

## 六、常见问题

1. **提示“python 不是内部或外部命令”**：安装 Python 时未加入 PATH，重新运行安装程序并勾选“Add Python to PATH”，或改用 `py siglab_cli.py`。
2. **`figures.py` 报缺少模块**：该脚本仅用于重新生成论文插图，需额外执行 `pip install pillow matplotlib`；`siglab.py` 与 `siglab_cli.py` 不依赖任何第三方库。
3. **`bench` 耗时较长**：RSA-3072 密钥生成与签名较慢，整套评测约需半分钟，属正常现象。
4. **密钥文件安全**：`*.key.json` 为演示密钥，其中私钥以十六进制明文保存，仅用于课程实验，不可用于真实业务系统；正式环境应使用硬件密码模块或受保护的密钥库。
5. **平台差异**：在 Linux/macOS 下以 `python3` 替代 `python` 即可，其余命令一致；不同机器的绝对耗时会有波动，相对关系与报告结论一致。
