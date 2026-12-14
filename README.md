# Wushang Agent 2.0 · 开发版

这是 C++20 实现，不再构建 Go Agent。需要 Wushang Dashboard v2，不能用旧密钥或旧配置。程序只主动连接一个本地指定的 HTTPS/WSS 主机，无监听端口、命令解释器、通用远程任务、文件传输或远程自更新。

## 构建与测试

- Windows x64：安装 MSVC x64、CMake ≥3.24、Ninja、vcpkg；设置 `VCPKG_ROOT` 后执行 `build.cmd`。vcpkg.json 固定基线，静态运行时。运行 `build\wushang-agent.exe sample` 检查真实采样。
- Linux x64：CMake、Ninja、GCC 13 或相当编译器，安装 pkg-config、binutils、zlib、libcap、libwebsockets、libcurl ≥7.85、OpenSSL、Protobuf（含匹配的 protoc）、toml++、GoogleTest 和 libsystemd 开发包。执行 `sh build.sh`。未包含 libsystemd 时服务和启动页不可用。原生 CI 的包名在 `.github/workflows/test.yml`。Linux 预设静态链接 protobuf-lite 和 libwebsockets，并使用头文件版 toml++。仍需要与构建平台兼容的 glibc、libstdc++、libcurl、OpenSSL、libcap 和（若构建时启用）libsystemd 等运行库。打包阶段会清除 LD_LIBRARY_PATH 试运行。详见 [Linux 实测](docs/linux-validation.md)。
- OpenWrt 25.12 ARM64 使用 ARMv8-A 基线。在 Linux 构建机上准备 ARM64 musl SDK、目标依赖（去掉 systemd 和 GTest，加 ubus、ubox、blobmsg_json 和 json-c）。导出 `STAGING_DIR`、`TARGET_STAGING`（target-* 根目录）、`OPENWRT_CXX`（编译器绝对路径）、`HOST_PROTOC`，运行 `sh build.sh openwrt`。已在 ImmortalWrt 25.12.2 上验证独立交叉构建。通用 SDK 流程和其他固件 ABI 仍需验证。详见 [ARM64 实测](docs/openwrt-validation.md)。

构建输出在 `dist`。Windows/Linux 构建会先执行 CTest。OpenWrt 交叉构建不替代实机测试。v2 协议源为 `protocol/wushang.proto`；变更需同步 Dashboard 副本、生成代码和两端 `protocol/SHA256SUMS`，并验证 Hello 黄金样例 `0a020802`。

安装 Python 的 websockets 10–13 和 OpenSSL 命令行工具后，运行 `python tests/reconnect.py build/linux/wushang-agent`（Windows 用 `build/wushang-agent.exe`）。测试仅监听本地回环地址，在临时目录生成短期证书并验证同一 Agent 进程连续断线三次后仍上报新状态。

## 安装和配对

1. 解压到独立的、只有本地管理员可写的目录，校验 `SHA256SUMS`。复制 `config.example.toml` 为 `config.toml`。`host` 只填主机名，`port` 为 HTTPS 端口。自签名或 OpenSSL 找不到系统信任库时，`ca` 填本机受信 CA 文件的绝对路径，不能跳过校验。证书须匹配主机名。配置及凭据不得放在共享目录。
2. 在 Dashboard 后台添加服务器，准备 10 分钟内有效的一次性配对码。安装期间在设备本地输入，不要写进 URL、配置、参数、脚本或日志。
3. **任选一种方式**：前台验证时从私有目录运行 `wushang-agent pair config.toml`，通过标准输入传入配对码，然后 `wushang-agent run config.toml`。`device.token` 与配置同目录，Windows 前台运行需自行限制 ACL。服务安装则直接使用下述安装器，不要先前台配对。切换安装方式需要撤销测试节点、重新配对。
4. Windows 服务：在提升权限的 PowerShell 执行 ` .\install.ps1`，安装到 Program Files 下的 WushangAgent，凭据目录默认只允许 SYSTEM/管理员。卸载 ` .\install.ps1 -Uninstall`。Linux systemd 或 OpenWrt procd：root 执行 `sh install.sh`，配置目录 `/etc/wushang`，卸载 `sh install.sh uninstall`。仅在可信的设备上以服务身份运行。安装、停服、版本替换及授权变更必须在本地完成。卸载保留配置和凭据以便本地升级；永久下线时在后台删除节点，再由设备管理员清除保留的凭据。

## 本地策略

`management = false` 是默认值。受限模式需手动改成 `true`，并在 `processes` 中逐项填写普通应用的绝对可执行文件路径、在 `services` 中逐项填写普通服务的内部名（systemd 含 `.service`），重启 Agent 后生效。空列表不授权。仅使用管理员控制、普通用户无法替换的对象；不要授权通用解释器、基础设施或安全组件。允许启停的服务也可能允许切换其自启动状态。不支持远程修改命令或创建对象。操作仅针对订阅中已有实例；结果 `unknown` 必须核对实际状态，不会自动重试。

`interfaces` 是参与整机流量统计的接口名列表，默认选物理网卡；VPS、路由器请显式选择应计费的接口，避免桥接和隧道重复计费。`disks` 过滤容量统计的挂载点或盘符。`private_targets` 是在本地授权的完整探测目标（含协议和路径的 URL、TCP 主机:端口或 ICMP 主机），不是网段或通配符。默认不允许访问私网与特殊地址。ICMP 目前为 IPv4，Linux 依赖系统允许 ping socket。

未打开详细页面时只发主机指标、心跳及探测；按订阅发有限分块与增量；断线后指数退避。进程明细和连接不写入 Flash。Windows 启动目录、Run、计划任务仅枚举；修改只支持符合策略的已有普通服务自动/手动切换。Linux 实现 systemd 系统服务；OpenWrt 实现 procd/ubus。未实现所有桌面自启动来源、驱动级传感器或按进程网络/GPU 归因。详见配套 Dashboard 的 docs/acceptance.md。
