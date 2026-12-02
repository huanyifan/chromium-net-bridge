# chromium-net-bridge

把 [NaiveProxy](https://github.com/klzgrad/naiveproxy) 裁剪后的 Chromium 网络栈编译成一个动态库，供其他程序在进程内调用：用 Chrome 的 TLS 栈直连任意 `host:port`，或经 NaiveProxy 兼容的 HTTP/2 / HTTP/3 代理建立隧道。

A shared library exposing NaiveProxy's trimmed Chromium network stack: direct TLS connections with Chrome's TLS stack, and tunnels through NaiveProxy-compatible HTTP/2 and HTTP/3 proxies.

## 下载

[Releases](../../releases) 里每个版本对应一个 NaiveProxy 正式版，命名为 `<NaiveProxy 标签>-b<桥接修订号>`，例如 `v154.0.8037.49-5-b1`。

| 平台 | 文件 | 库 |
|---|---|---|
| Linux x64 | `…-linux-x64.tar.xz` | `libtrojan_chromium.so` |
| Linux arm64 | `…-linux-arm64.tar.xz` | `libtrojan_chromium.so` |
| macOS arm64 | `…-mac-arm64.tar.xz` | `libtrojan_chromium.dylib` |
| macOS x64 | `…-mac-x64.tar.xz` | `libtrojan_chromium.dylib` |
| Windows x64 | `…-win-x64.zip` | `trojan_chromium.dll` |

每个压缩包里有库文件、`bridge.h`、NaiveProxy 的 `LICENSE`、`BUILD-INFO`（平台、ABI、两边的提交和 Chromium 版本）和库的 SHA-256。

校验：

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify chromium-net-bridge-<版本>-linux-x64.tar.xz -R huanyifan/chromium-net-bridge
```

第二条验证文件确实由本仓库的 GitHub Actions 构建（[build provenance](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)）。

## 接口

见 [`bridge/bridge.h`](bridge/bridge.h)。所有调用都是异步的，结果通过回调返回一次；负数是 Chromium 的 net 错误码。

| ABI | 新增 |
|---|---|
| 1 | `trojan_net_start`、`trojan_net_open`（经代理的隧道）、`read`、`write`、`close` |
| 2 | `trojan_net_open_tls`：用 Chrome 的 TLS 栈直连 `host:port`，按 `sni` 校验证书 |

`trojan_net_abi()` 返回库的 ABI 版本，调用方应先检查。运行时是进程级的：`trojan_net_start` 只调用一次，Chromium 的线程在进程结束前一直存在。

## 怎么构建的

- [`build.yml`](.github/workflows/build.yml)：按标签拉取 NaiveProxy 源码，用 [`install_bridge.py`](bridge/install_bridge.py) 把 `naive` 可执行目标复制为动态库目标（同一套源文件、依赖和编译参数），再用 NaiveProxy 自己的 `get-clang.sh` 和 `build.sh` 编译。各平台的 runner 与 NaiveProxy 官方构建相同；Linux arm64 在 x64 上交叉编译，再到 Arm runner 上测试。
- 每个库都在原生 runner 上跑 [`tests/smoke.py`](tests/smoke.py)：检查 ABI 和导出函数，用 Chrome 的 TLS 栈连一个公网 HTTPS 站点并完成一次 HTTP 交互，再确认证书名不符时连接失败。
- [`sync.yml`](.github/workflows/sync.yml)：每天检查 NaiveProxy 的最新正式版，还没有对应的发布就构建并发布。桥接代码有改动时，提高 [`BRIDGE_REVISION`](BRIDGE_REVISION) 即可在下一次同步时发布新修订。

手动构建：Actions → Build → Run workflow，可指定 NaiveProxy 标签，勾选 publish 则发布。

## 许可

本仓库的桥接代码使用 BSD 3-Clause（见 [LICENSE](LICENSE)）。发布的库包含 NaiveProxy 和 Chromium 的代码，使用它们各自的许可（BSD 3-Clause，随压缩包附带）。
