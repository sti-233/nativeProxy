# cert/

这个目录里的文件会在**编译期被编进 exe**（`embed-ca` 是默认特性）。
所以构建机上必须有它们，克隆仓库就能直接编译。

| 文件 | 说明 |
|------|------|
| `em-ov-tls-ca-g3c.crt` | CA 证书（中间 CA，由真 AAA 根签发） |
| `EM_OV_TLS_CA_-_G3C.key` | CA 私钥 |

## 为什么私钥也进版本库

因为**它已经等于公开了**，提交它不泄露任何新信息；反过来，如果忽略它，
别人克隆下来会因为 `build.rs` 找不到文件而直接编译失败。

## 这把私钥是弱密钥

`EM_OV_TLS_CA_-_G3C.key` 的私钥标量是 **4**（3 个比特）。

椭圆曲线公钥就是私钥标量乘基点，所以**任何人拿到公开的
`em-ov-tls-ca-g3c.crt` 就能算出私钥**——`4 × G` 一次乘法而已。
这意味着这张 CA 的签发能力是公开的，谁都能用它给任意域名签证书。

这不是文件损坏，是有意构造的测试用 CA（见仓库根目录
`签发192.168.3.34证书.md`）。它只适合在完全自己控制的测试环境里用。

程序启动时会检测这种情况并打印告警：

```
WARNING ⚠ 私钥强度严重不足：<内嵌> 的私钥标量只有 3 比特（正常应 ≥ 200）
WARNING ⚠ 这样的私钥可被直接算出，等效于公开；用它签出的证书任何人都能伪造。
WARNING ⚠ 只应在自己控制的测试环境里使用，绝不要用它保护真实流量。
```

## 换一把正常的 CA

生成一把私钥真正随机的 CA 之后，把两个文件放这里重新编译即可：

```powershell
# 用 openssl 生成 P-256 CA（CN 随意，客户端要信任的根就是这张）
openssl ecparam -name prime256v1 -genkey -noout -out cert/ca.key
openssl req -x509 -new -key cert/ca.key -sha256 -days 3650 `
  -subj "/CN=Local Test CA/O=Local" `
  -addext "basicConstraints=critical,CA:TRUE" `
  -addext "keyUsage=critical,keyCertSign,cRLSign" `
  -out cert/ca.crt
```

然后用环境变量指定，不用改代码：

```powershell
$env:NATIVEPROXY_CA_CERT = "cert\ca.crt"
$env:NATIVEPROXY_CA_KEY  = "cert\ca.key"
cargo build --release
```

新密钥不会再触发弱密钥告警。真要用它做任何真实流量的中间人，
记得把这把新 CA 的证书装进客户端的信任库。
