# chromium-net-bridge

把 [NaiveProxy](https://github.com/klzgrad/naiveproxy) 裁剪后的 Chromium 网络栈同时编译成动态库和静态库，供其他程序在进程内调用：用 Chrome 的 TLS 栈直连任意 `host:port`，或经 NaiveProxy 兼容的 HTTP/2 / HTTP/3 代理建立隧道。

Shared and static libraries exposing NaiveProxy's trimmed Chromium network stack: direct TLS connections with Chrome's TLS stack, and tunnels through NaiveProxy-compatible HTTP/2 and HTTP/3 proxies.

## 下载

[Releases](../../releases) 里每个版本对应一个 NaiveProxy 正式版，命名为 `<NaiveProxy 标签>-b<桥接修订号>`，例如 `v154.0.8037.49-5-b1`。

每个平台分别提供动态包和静态包。动态包沿用原文件名，静态包在平台名后加 `-static`，例如 `…-linux-x64-static.tar.xz`。较早版本只提供动态包。

| 平台 | 动态包中的库 | 静态包中的库 |
|---|---|---|
| Linux x64 / arm64（`.tar.xz`） | `libchromium_net_bridge.so` | `libchromium_net_bridge_static.a` |
| macOS x64 / arm64（`.tar.xz`） | `libchromium_net_bridge.dylib` | `libchromium_net_bridge_static.a` |
| Windows x64（`.zip`） | `chromium_net_bridge.dll` | `chromium_net_bridge_static.lib` |

每个压缩包里有对应的库、`bridge.h`、NaiveProxy 的 `LICENSE`、`BUILD-INFO`（平台、ABI、两边的提交和 Chromium 版本）和库的 SHA-256。

使用静态库时，在调用方包含 `bridge.h` 前定义 `CNB_STATIC`，并在最终链接时传入静态库的完整路径。链接成功后，部署程序时无需携带 bridge 动态库。系统库和框架仍由目标平台提供。静态包的 `BUILD-INFO` 记录 Chromium Clang 版本。`STATIC-LINK.json` 记录测试程序的 GN 配置，包括该平台的依赖库、框架和链接参数。上游的发布配置会使用 ThinLTO，最终链接需要能读取对应 LLVM 位码的链接器。文件中相对于构建目录的工具链和 SDK 路径需按本机安装位置调整。

校验：

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify chromium-net-bridge-<版本>-linux-x64.tar.xz -R huanyifan/chromium-net-bridge
```

第二条验证文件确实由本仓库的 GitHub Actions 构建（[build provenance](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)）。

## 接口

见 [`bridge/bridge.h`](bridge/bridge.h)。负数结果是 Chromium 的 net 错误码（`net/base/net_error_list.h`）。

经代理的隧道与 NaiveProxy 一样使用外层连接：

- 所有隧道共用一条 HTTP/2 或 HTTP/3 连接，30 分钟后新隧道改用新连接，没有流的连接每分钟清理一次。
- 每条新连接先像浏览器那样访问代理的首页及其样式、脚本和图片（NaiveProxy 的 `PreambleGetter`），隧道等首页结束后再建立，最多等 5 秒；此后每条新隧道都伴随一次对这些路径的随机请求。
- 隧道的 END_STREAM 帧填充到 48–72 字节，与 NaiveProxy 关闭隧道时的长度相同。

首页访问比 NaiveProxy 更接近 Chrome（[`page_requests.py`](bridge/page_requests.py)）：首次加载的图片用 GET 而不是 HEAD，文件都读完而不是中途重置；HTTP/3 的优先级帧与请求同在一个包里。

与 NaiveProxy 不同之处：连接断开后到达的多条隧道等同一条新连接，不各自新建；一条连接上已有 80 条隧道，或者调用方停读的隧道快占满连接的接收窗口时，新隧道使用另一条连接。后者对 QUIC 是已有两条隧道停读（当前 Chromium 的每条流有 6 MiB 接收窗口，连接共享 15 MiB），对 HTTP/2 是连接的窗口剩不到 60 MiB（每条流 64 MiB，连接共享 128 MiB，所以只有一条隧道停读时不会发生）；停读的隧道恢复读取或关闭后，新隧道回到原来的连接。没有这一条，新隧道会收不到数据。每条停读的 HTTP/2 隧道最多占用 64 MiB 内存。HTTP/1.1 代理和直连 TLS 不受影响。

| ABI | 函数 |
|---|---|
| 1 | `cnb_abi`、`cnb_start`、`cnb_open`（经代理的隧道）、`cnb_read`、`cnb_write`、`cnb_close` |
| 2 | `cnb_open_tls`：用 Chrome 的 TLS 栈直连 `host:port`，按 `sni` 校验证书 |
| 3 | `cnb_set_option`：在 `cnb_start` 之前设置运行时选项 |
| 4 | `cnb_shutdown_write`：只结束写方向，读方向继续 |

早期的 `trojan_net_*` 名称作为 ABI 2 及以前函数的别名保留，两套名称共享同一个运行时；ABI 3 起新增的函数只有 `cnb_*` 名称。调用方应先用 `cnb_abi()` 检查版本。

`cnb_set_option(name, value)` 只能在 `cnb_start` 成功之前调用，成功返回 0；名称或取值为 NULL、不认识时返回 `ERR_INVALID_ARGUMENT`，什么都不改；运行时已启动则返回 `ERR_FAILED`。同一选项再设一次会覆盖前值；启动失败后，已设的选项对下一次启动仍然有效。目前只有一个选项：

| 名称 | 取值 | 作用 |
|---|---|---|
| `quic_congestion_control` | `cubic`（不设时 Chromium 的默认）、`bbr`、`bbr2` | 运行时新建的 QUIC 连接使用的拥塞控制算法，经由 QUICHE 的进程级标志 `quic_default_to_bbr` / `quic_default_to_bbr_v2` 设置。`install_bridge.py` 会检查这两个标志在所用源码中存在，否则拒绝安装，避免按名称设置时被静默忽略。`bbr2` 的起步速率改为每个往返两个窗口，与 `cubic` 相同，否则数据不多时同时新建的隧道会合用 QUIC 包 |

调用约定：

- 每个带回调的调用恰好回调一次，可能在调用返回前，也可能在 Chromium 的网络线程上。回调里的 `data` 只在回调期间有效，需要自行复制。
- 运行时是进程级的：`cnb_start` 最多成功一次，之后 Chromium 的线程一直运行到进程结束，库不能再卸载（不要 `dlclose` / `FreeLibrary`）。
- 每个流同一时间只能有一个读和一个写。写回调报告 `size` 表示数据已进入发送队列；报错则这批数据不会发出。已复制但网络线程尚未接收的写入数据全局上限 16 MiB，超出时立即以 `ERR_INSUFFICIENT_RESOURCES` 失败。
- `host` 只接受域名、IPv4 或 IPv6（带不带方括号均可）；含用户信息、端口、路径、查询、片段或空白的一律以 `ERR_INVALID_ARGUMENT` 立即失败。
- `cnb_shutdown_write` 排在已接受的数据之后：HTTP/2 隧道发 END_STREAM，HTTP/3 隧道发 FIN，直连 TLS 发 close_notify。回调报告 0 表示全部已离开该流的缓冲，此后再 `cnb_close` 不会截断它。反过来，对端先结束时本端仍可继续写。Chromium 自身没有这一操作，由 [`half_close.py`](bridge/half_close.py) 在安装时修改对应的套接字源码，锚点不符就拒绝安装。经 HTTP/1.1 代理的隧道返回 `ERR_NOT_IMPLEMENTED`。
- `cnb_close` 立即返回，未完成的回调以 `ERR_ABORTED` 结束；已接受的数据仍会在 30 秒内尽量发完，与关闭套接字相同。

## 怎么构建的

- [`build.yml`](.github/workflows/build.yml)：按标签拉取 NaiveProxy 源码，固定到标签对应的提交，用 [`install_bridge.py`](bridge/install_bridge.py) 从 `naive` 可执行目标提取两种库共用的 GN `source_set`。一次 Ninja 构建复用这些编译对象，链接动态库并归档完整静态库，使用 NaiveProxy 自己的工具链和构建参数。各平台的步骤在 [`build-platform.yml`](.github/workflows/build-platform.yml)，runner 与 NaiveProxy 官方构建相同；Linux arm64 在 x64 上交叉编译，构建完即到 Arm runner 上测试，不等其他平台。编译对象用 ccache（Linux、macOS）/ sccache（Windows）缓存：PR 只恢复，main 上成功的构建才保存。
- 动态库的桥接接口导出符号有 [`exports.map`](bridge/exports.map) 里的 16 个（ELF 用 version script，Mach-O 用 exported symbols list，Windows 用 .def），打包时用 [`tests/check_exports.py`](tests/check_exports.py) 校验。
- 静态库由一个 C 程序直接链接，并在对应架构上独立启动，检查两套 ABI 名称和网络栈初始化。
- 动态库在原生 runner 上跑 [`tests/smoke.py`](tests/smoke.py)：检查两套导出名称和 ABI（与 `bridge.h` 一致）、非法 `host` 的拒绝、启动失败后重试与并发启动只成功一次，经本地 HTTP 代理建立隧道并核对 CONNECT 目标与数据往返，用 Chrome 的 TLS 栈连一个公网 HTTPS 站点并完成一次 HTTP 交互，再确认证书名不符时返回 `ERR_CERT_COMMON_NAME_INVALID`。
- [`sync.yml`](.github/workflows/sync.yml)：每天检查 NaiveProxy 的最新正式版，还没有对应的发布就构建并发布。桥接代码有改动时，提高 [`BRIDGE_REVISION`](BRIDGE_REVISION) 即可在下一次同步时发布新修订。

手动构建：Actions → Build → Run workflow，可指定 NaiveProxy 标签，勾选 publish 则发布（只在 main 分支上发布，已存在的版本不会覆盖）。

## 许可

本仓库的桥接代码使用 BSD 3-Clause（见 [LICENSE](LICENSE)）。发布的库包含 NaiveProxy 和 Chromium 的代码，使用它们各自的许可（BSD 3-Clause，随压缩包附带）。
