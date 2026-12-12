# nativeProxy

`proxy.py` + `dns.py` 的 Rust 重写，行为 1:1 对齐。两个二进制，无运行时依赖。

| 二进制 | 对应 | 作用 |
|--------|------|------|
| `proxy.exe` | `proxy.py` | 按 ClientHello 里的 SNI 分流 TLS 流量 |
| `dns.exe` | `dns.py` | 把所有 A 查询劫持到指定 IP（UDP + TCP） |

## 它到底在干什么

正常情况下一台机器要访问 `spark.changyan.com`，但那个域名要么解析不到、
要么服务端关着。这个代理做的是：

1. 客户端连到代理的 443，代理**先只读 ClientHello**，从里面取出 SNI；
2. 按 SNI 决定这条连接怎么走：
   * **跳板页** —— 完全不连网络，本地回一页 HTML，并注册一个 Service Worker。
     之后断网也能打开，因为页面已经在浏览器缓存里；
   * **路由规则** —— 命中就回 302，把客户端指到别处（比如把某张远程头像
     换成内网的一张）；
   * **源站反代** —— 本地终止 TLS，把请求转发到配置的源站，顺手补 CORS；
   * **MITM 透传** —— 本地终止 TLS，再以 HTTPS 连真实目标；
   * **纯透传** —— 什么都不改，字节原样搬运。
3. 顺带把 DNS 也接管：所有域名解析到同一个 IP，客户端才不会在第一步就失败。

## 为什么用 Rust

原版是 Python asyncio。这个程序的核心难点不是业务逻辑，而是**在 TLS
握手开始之前就拿到 SNI，并且一个字节都不能丢**。Python 版靠 `MemoryBIO`
手工驱动 `ssl.SSLObject`；Rust 的 `rustls::ServerConnection` 提供同样的
接口（`read_tls` / `process_new_packets` / `write_tls`），是一一对应的，
移植时不用重新设计协议状态机。

另外证书现签是热路径（每条新域名都要签一张），rcgen 直出 ECDSA 证书，
比 Python 走 `cryptography` + subprocess 调 openssl 快得多。

## 构建

```powershell
.\build.ps1              # 默认：CA 从 cert/ 编进 exe，单文件
.\build.ps1 -NoEmbedCa   # 不内嵌，运行时读 cert/
.\test.ps1               # 114 个测试
```

产物复制到 **`build\`**：`build\proxy.exe`、`build\dns.exe`。
`build\` 不进版本库。

详见 [BUILD.md](BUILD.md)。**Windows 上必须先设 `CARGO_PROFILE_DEV_DEBUG=0`**，
否则 MSVC 编译 ring 会报 D8050（脚本已经设好）。

### CA 来源

**默认把 `nativeProxy\cert\` 下的证书和私钥编进 exe**，产物是单文件，
拷到任何地方都能跑，不需要带 `cert/` 目录。编译时 `build.rs` 按这个顺序找：

1. 环境变量 `NATIVEPROXY_CA_CERT` / `NATIVEPROXY_CA_KEY`
2. `nativeProxy\cert\`
3. 上一级目录的 `cert\`

找不到会直接编译失败——静默退回自签会让人以为成功了。

运行时三种状态分得很清：

| 命令行 | 行为 |
|---|---|
| 什么都不给 | 用内嵌的 CA（`-NoEmbedCa` 构建则读 `cert/`） |
| `--ca-cert a.crt --ca-key a.key` | 用指定的文件；读不到就告警并退回内嵌 |
| `--ca-cert none --ca-key none` | 完全不用 CA，退回自签 |

只给其中一个会直接报错。

> ⚠ **`cert/` 里那把 CA 私钥是弱密钥（标量 = 4），等于公开。**
> 任何人拿到 `em-ov-tls-ca-g3c.crt` 这张公开证书就能反推出私钥，
> 进而给任意域名签证书。内嵌它不会让它更不安全（本来就公开），
> 但**你分发的每个 exe 都自带伪造任意网站证书的能力**。
> 只在自己控制的测试环境里用。程序启动时会打印告警。

## 用法

参数与 Python 版完全一致，可以直接对照 `proxy.py --help`。

```powershell
# 默认：监听 443，经本机 7897 的上游代理转发
.\build\proxy.exe

# 直连、换个端口、开调试日志
.\build\proxy.exe --upstream none --port 8443 -v

# 只反代一个域名到内网源站
.\build\proxy.exe --origin "spark.changyan.com=http://192.168.100.17:1145" --no-mitm

# DNS 劫持（53 被占用时换端口，见下）
.\build\dns.exe --target 192.168.100.17
```

### dns.exe 的 53 端口

`dns.exe` 默认绑**探测到的本机内网地址**的 53 端口，不是 `0.0.0.0`。

这个默认值有讲究：Windows 上 `0.0.0.0:53` 经常被
**Internet 连接共享（ICS，服务名 `SharedAccess`）** 占着，
绑 `0.0.0.0` 会直接失败：

```
ERROR 无法监听：端口 53/udp 已被占用。
```

而绑**具体网卡地址**不冲突——内核允许一个通配绑定和一个具体绑定
同时存在，具体地址优先。所以除非你确实需要监听所有网卡，别改成
`--listen 0.0.0.0`。

真要绑 `0.0.0.0` 又撞上了，两条路：

```powershell
# 1) 停掉 ICS（需要管理员；如果你在用 ICS 共享网络，别停）
Stop-Service SharedAccess

# 2) 换个高位端口
.\build\dns.exe --port 15353 --target 192.168.100.17
```

换端口后要把客户端/路由器的 DNS 指向 `<本机IP>:15353`。
查谁占着某个端口：

```powershell
Get-NetUDPEndpoint -LocalPort 53 |
  ForEach-Object { (Get-Process -Id $_.OwningProcess).ProcessName }
```

### 本机 IP 是自动识别的

默认源站、跳板页地址、`dns.exe` 的监听地址与劫持目标，都用**启动时探测到的
本机内网地址**，换网络（家里 / 公司 / 手机热点）不用改任何配置。

探测逻辑在 `src/localip.rs`，思路沿用 `LocalServerKt` 的 `LocalIp.kt`：
枚举所有网卡的 IPv4 按「像不像局域网地址」打分取最高分。

单靠「是不是虚拟网卡」不够——Windows 上 Hyper-V 网卡和代理软件的 TUN 网卡
（Mihomo / Clash）都不报自己是虚拟的，所以**网卡名与网段要一起判**：

| 情况 | 加减分 |
|---|---|
| RFC1918 私有地址 | +100 |
| 公网地址 | −60 |
| `192.168.` | +30 |
| `10.` | +15 |
| `172.` | −20（常被 WSL / Docker 占用） |
| `198.18.` / `198.19.`（RFC2544，代理 TUN 爱用） | −200 |
| 网卡名含 `hyper-v`/`wsl`/`mihomo`/`clash`/`tun`/… | −200 |

本机实测：

```
198.18.0.1       Mihomo                        score=-460
192.168.100.17   WLAN                          score=130    ← 选中
172.29.112.1     vEthernet (WSL ...)           score=-120
```

结果缓存 30 秒，DHCP 换地址能自己跟上。

**探测不准时**用环境变量覆盖：

```powershell
$env:PROXY_IP = "192.168.3.34"
```

命令行里也可以显式指定，或写 `auto` 表示自动探测：

```powershell
.\build\dns.exe --listen 0.0.0.0 --target auto
.\build\proxy.exe --landing "site.test=https://{ip}:1145/page.html"   # {ip} 会展开
```

### 几个容易踩的参数

* `--upstream none` —— 不走上游代理，直连目标。默认是 `127.0.0.1:7897`。
  如果 DNS 已经把域名指到本机，直连会自己连自己。
* `--no-mitm` —— 只对 `--origin` / `--fallback-origin` 命中的连接本地终止。
  默认是**所有域名都 MITM**，这样才能给所有响应补 CORS 头。
* `--deny-client none` —— 取消默认的 `192.168.125.0/24` 黑名单。
* `--fallback-origin auto` —— 客户端没发 SNI（`https://<ip>/` 直连）时，
  以客户端**连进来的那个本地 IP** 当源站。

## 模块划分

```
src/
  hello.rs    ClientHello 增量重组 + SNI 解析
  tls.rs      把已读到的 ClientHello 喂回 rustls 的手动驱动层
  cert.rs     CA 加载、按 SNI 现签叶子证书、缓存
  http.rs     请求/响应头解析、分块编解码、头改写、CORS、本地应答
  origin.rs   源站解析、路径路由、跳板页与 SW
  record.rs   请求响应落盘
  server.rs   连接处理主流程：抓 SNI → 分流 → 反代 / 透传
  dns.rs      DNS 劫持（UDP + TCP + EDNS + 来源 ACL）
  net.rs      IP / CIDR
  config.rs   命令行参数（手写解析，对齐 argparse 语义）
  log.rs      日志
```

## 与 Python 版的已知差异

* **没有** `mkcert.py`。Rust 版不生成自建根证书——默认直接用仓库 `cert/`
  下那套真实 CA（客户端本来就信任它的链）。CA 不可用时退回自签。
* 证书缓存写在 `.certcache/<host>.pem`，供外部工具扫域名用。
* `--verify-upstream` 读系统根证书（`rustls-native-certs`）。读不到时会在
  日志里明说，而不是让用户对着随机 502 猜。
