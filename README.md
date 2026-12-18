# 🔐 TLSBento

只连接一个指定的 HTTPS 端点，检查证书和实际 TLS 协商结果。仅用于你管理的端点或本地测试环境；没有扫描、批量目标、自动部署或跳过验证功能。

## 🚀 Get started / 开始前

```sh
git clone https://github.com/BuBuXSY/TLSBento.git
cd TLSBento
python3 --version
openssl version
# 查看离线示例，不连服务器 / inspect the sample offline
python3 -m json.tool examples/report.json
```

## 🎛️ Run against your endpoint / 测试自己的端点

```sh
python3 tlsbento.py your-host.example
python3 tlsbento.py your-host.example --warn-days 14 --fail-on-expiry-warning
python3 tlsbento.py 127.0.0.1 --port 8443 --ca-file ./test-ca.pem
```

需要 Python 3.10+ 和 OpenSSL CLI；用系统 OpenSSL 信任库验证身份及证书，额外 CA 文件由自己指定。默认端口 443；默认超时 8 秒。验证失败退出 1，不输出误导性的成功报告；无效 CLI 参数退出 2。不同系统的 OpenSSL 信任库可与浏览器不同。

- **证书**：叶公钥类型/曲线、证书签名算法、剩余有效天数、服务器送来的证书数量。服务端没有发送根证书是正常的，数量不代表验证路径长度。
- **到期预警**：有效期剩余不超过默认 30 天时，`expiry_status` 为 `warning`；可用 `--warn-days 1–3650` 调整。默认只报告，不改变退出码；加 `--fail-on-expiry-warning` 后，成功验证但触发预警时仍输出 JSON，退出码为 3，无法读取到期日则退出 1。判断按有效期剩余秒数，显示的 `days_remaining` 向下取整。
- **握手**：这一次连接实际协商的 TLS 版本、Cipher 和可识别的组。输出未提供组名时为 `unknown`；不会按证书曲线猜测。
- ECDSA P-384 不是抗量子算法。即使观察到混合组（例如 X25519MLKEM768），也不代表证书签名具备抗量子性，或其他客户端同样会协商该组。

## 🧭 How to read a result / 看哪一项

| 你要确认什么 | 看这里 | 不应推出什么 |
| --- | --- | --- |
| 浏览器入口快到期了吗？ | 测试公开 HTTPS 入口，查看 `expiry_status` | CDN 入口和回源可能不是同一个证书 |
| 证书用 P-384 吗？ | 看叶公钥曲线 | 不等于 TLS 握手组，也不等于抗量子 |
| 这次握手用了什么？ | 看握手组；`unknown` 表示未观测到 | 不用证书签名算法填补未知值 |

分别记录有权限测试的 CDN 入口和源站。身份验证报错时核对主机名、信任库与证书链，不要跳过验证。 / Keep edge and origin probes separate. For a verification failure check hostname, trust roots and certificate chain.

## 🧪 Test / 本地验证

```sh
python3 -m unittest discover -s tests -v
```

`examples/report.json` 是结构示例，不是线上测量。
