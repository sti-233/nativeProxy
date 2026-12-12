# 构建说明

## 环境

* Rust 1.80+（实测 1.99.0-nightly，x86_64-pc-windows-msvc）
* Windows 上需要 MSVC 工具链（`cl.exe`）

## Windows 上的一个坑

本机 MSVC 在编译 `ring` 的 C 代码时会报：

```
cl : Command line error D8050 : cannot execute '...c1.dll':
     failed to get command line into debug records
```

这是 `cc-rs` 传给 `cl.exe` 的 `-Z7 -Brepro` 与本机 MSVC 的交互问题，
不是代码问题。**构建前关掉构建脚本的调试信息即可**：

```powershell
$env:CARGO_PROFILE_DEV_DEBUG="0"
$env:CARGO_PROFILE_TEST_DEBUG="0"
cargo build --release
```

`build.ps1` 已经把这两个变量设好了。

## 构建

```powershell
.\build.ps1              # 默认：CA 编进 exe，单文件
.\build.ps1 -NoEmbedCa   # 不内嵌，运行时读 cert/
```

产物复制到 **`build\`**（该目录不进版本库）：

| 文件 | 大小 | 说明 |
|------|------|------|
| `build\proxy.exe` | ~3.07 MB | SNI 分流代理 |
| `build\dns.exe` | ~0.71 MB | DNS 劫持服务 |

cargo 的原始产物仍在 `target\release\`，`build\` 只是复制过来的交付目录。

内嵌版比不内嵌版大 5632 字节（两个 PEM 的字节数），功能完全一样，
区别只在于 CA 从哪来。

### 脚本执行策略

如果 `.\build.ps1` 报「未对文件进行数字签名」，先看是不是下面的
**完整性级别**问题；确认无关时可以用：

```powershell
powershell -ExecutionPolicy Bypass -NoProfile -File .\build.ps1
```

脚本文件是 **UTF-8 with BOM**。PowerShell 5.1 读无 BOM 的 UTF-8 会按
GBK 解码，中文注释被拆坏后整个脚本解析失败（报 `Missing closing '}'`）。
改这两个 `.ps1` 时注意保留 BOM——用某些编辑器/工具保存会悄悄去掉它。

### 目录的完整性级别（Low IL）

`RemoteSigned` 只该拦「来自网络」的脚本，但这里曾出现**所有**本地新建的
`.ps1` 都被拒绝。根因不是策略，是目录的完整性标签：

```powershell
icacls D:\Desktop\proxy        # 显示 Mandatory Label\Low Mandatory Level
```

`D:\Desktop\proxy` 被标成了 **Low 完整性级别**，其下新建的文件都继承这个
标签。PowerShell 把 Low IL 的文件视为不可信，即使没有 Zone.Identifier
也拒绝执行。可以这样确认是不是同一个原因：

```powershell
# 在正常目录建个脚本能跑，然后把它设成 Low IL，再跑就失败
icacls .\x.ps1 /setintegritylevel Low
```

修复（需要目录的写权限，否则会报 `Access is denied`）：

```powershell
icacls D:\Desktop\proxy /grant "$env:USERNAME:(OI)(CI)F"
icacls D:\Desktop\proxy /setintegritylevel (OI)(CI)Medium
# 子目录若仍带 Low 标签，逐个处理
Get-ChildItem D:\Desktop\proxy -Directory -Recurse |
  ForEach-Object { icacls $_.FullName /setintegritylevel (OI)(CI)Medium }
```

### 脚本里 cargo 的 stderr

`build.ps1` / `test.ps1` 用 `$ErrorActionPreference = "Stop"` 保证出错即停。
但 cargo 会把 warning（如「CA 已内嵌进二进制」）写到 stderr，PowerShell
会把它包装成 `NativeCommandError` 并当成致命错误中断脚本——现象是
**构建看起来失败、产物却没复制**。

所以两个脚本对 cargo 调用都临时改成 `Continue`，只用 `$LASTEXITCODE`
判断成败。改脚本时别把这段去掉。

## CA 从哪来

`embed-ca` 是**默认特性**。`build.rs` 会把 `nativeProxy\cert\` 下的
证书与私钥 PEM 读进来，生成 `$OUT_DIR/embedded_ca.rs`（两个 `const &str`），
再被 `src/cert.rs` 的 `embedded` 模块 `include!` 进来。

编译期查找顺序：

1. `NATIVEPROXY_CA_CERT` / `NATIVEPROXY_CA_KEY` 环境变量
2. `nativeProxy\cert\`
3. 上一级目录的 `cert\`

找不到直接编译失败，不会静默跳过。

运行时由 `CaChoice` 三态决定（`src/config.rs`）：

| 命令行 | 行为 |
|---|---|
| 什么都不给（`Auto`） | 内嵌优先；`-NoEmbedCa` 构建则读默认 `cert/` 路径 |
| `--ca-cert a.crt --ca-key a.key`（`Files`） | 读指定文件；失败则告警并退回内嵌 |
| `--ca-cert none --ca-key none`（`Disabled`） | 完全不用 CA，退回自签 |

只给 `--ca-cert` 或只给 `--ca-key` 会直接报错。

> 为什么用三态枚举而不是两个 `Option<String>`：`None` 无法区分
> 「用户没提」和「用户显式关掉」。用 `Option` 时默认配置里填着路径，
> 于是每次启动都会先尝试读外部文件、失败、再回退，日志里多一条
> 无意义的告警。

## 弱密钥告警

启动时会检查 CA 私钥标量的有效比特数（`cert::check_weak_key`）。
低于 200 比特会打印三行告警。

**`cert/` 里那把 CA 私钥的标量是 4（3 比特），等于公开。**
任何人拿到 `em-ov-tls-ca-g3c.crt` 这张公开证书就能反推出私钥，
因为它就是基点的 4 倍。这不会让内嵌变得「更不安全」（本来就公开），
但意味着**你分发的每个 exe 都自带伪造任意网站证书的能力**。

## 测试

```powershell
.\test.ps1
```

114 个测试：

* 95 个单元测试 —— 各模块的纯逻辑（ClientHello 解析、HTTP 头处理、
  分块编解码、CIDR、路径匹配、DNS 报文编解码、弱密钥检测、CA 配置解析等）
* 8 个反代端到端 —— 真起源站 + 代理，走真实 TLS 握手
* 3 个 MITM 端到端 —— 代理本地终止 TLS 后再以 HTTPS 连真实目标
  （走 `Upstream::Tls`，和明文源站是两条不同的代码路径）
* 4 个透传 / DNS 端到端 —— 逐字节透传、UDP/TCP DNS 查询
* 4 个真实 CA —— 用 `cert/` 里那把 P-384 私钥签叶子，验证签名可被
  CA 公钥验过、扩展齐全、有效期不超出 CA

真实 CA 那组测试需要 `cert/`；没有就自动跳过。
