# 无伤 Linux 服务器管理面板与 Agent 开发指南

[安装与使用](../README.md) · [CI 与发布](release.md) · [Linux 验证记录](linux-validation.md) · [OpenWrt 验证记录](openwrt-validation.md)

**编译发布包请先看[发布指南](release.md)**。Linux（含内嵌的 `panel-web`）和 OpenWrt 用 CNB，Windows 用 GitHub Actions。独立的 [Go Dashboard](https://github.com/CyL-Cly/wushang-panel#从源码构建) 在本机编译。

## 从源码构建

以下命令仅用于本地开发和测试，在 Agent 仓库根目录执行。Windows 与 OpenWrt 只构建监控客户端。

Windows 和 Linux 首次构建会下载并校验 TinyXML2 11.0.0。Windows 静态编译 SQLite 3.50.4，Linux 需要带 JSON 支持的 SQLite 3 开发包（Debian 系为 libsqlite3-dev）。OpenWrt 不构建网站访问 IP 统计模块，无需 TinyXML2、SQLite 或 ip2region。

### Windows x64

新机器上可单独保存 `setup-build-env.ps1`，以管理员身份运行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-build-env.ps1
```

脚本检查并补装 Git、Visual Studio Build Tools、Windows SDK、CMake 和 Ninja，从 `https://cnb.cool/runner_action/wushang-agent` 克隆源码，按 `vcpkg.json` 锁定的提交准备 vcpkg，再执行 `build.cmd`。默认工作目录是 `C:\ws-build`，构建日志为 `build.log`，压缩包为 `wushang-agent\dist\wushang-agent-windows-amd64.zip`。

可用 `-WorkDir D:\ws-build` 指定短路径，用 `-NoMirror` 禁用默认的 GitHub 下载镜像 `gh-proxy.com`。重复执行时脚本检查源码目录和远端地址，仅做快进更新。若 vcpkg 基线变更，请用 `-VcpkgRoot` 指定新的空目录。

如需直接编译当前检出的源码，准备 MSVC x64、CMake 3.24 或更高版本、Ninja 和 vcpkg，并设置 `VCPKG_ROOT`：

```cmd
build.cmd
```

构建、CTest 和打包依次执行，产物位于 `dist/`。

### Linux x64

准备 C++20 编译器、CMake、Ninja、pkg-config、binutils、zlib、libcap、libwebsockets、libcurl 7.85 或更高版本、OpenSSL、Protobuf（含匹配的 `protoc`）、toml++ 和 GoogleTest。Linux 面板还需要 Argon2 开发包（Debian 系为 `libargon2-dev`）、Node.js 和 npm。需要 systemd 支持时还应安装 libsystemd 开发包。

先构建无伤面板前端。CMake 配置时会检查 `panel-web/dist/index.html`，编译时将页面嵌入程序。

```sh
npm --prefix panel-web ci
npm --prefix panel-web run build
sh build.sh
```

脚本会校验协议摘要、运行 CTest、检查安装后的程序并生成 `dist/wushang-agent-linux-amd64.tar.gz`。

### OpenWrt ARM64

准备 ARM64 musl SDK、目标依赖和与目标 Protobuf 匹配的宿主 `protoc`，设置 `STAGING_DIR`、`TARGET_STAGING`、`OPENWRT_CC`、`OPENWRT_CXX` 与 `HOST_PROTOC`。

```sh
sh build.sh openwrt
```

交叉构建不等同于实机验收，部署前必须核对目标固件的架构与动态库 ABI。

## 本地检查

构建完成后可执行真实采样：

```powershell
# Windows
.\build\wushang-agent.exe sample
```

```sh
# Linux
./build/linux/wushang-agent sample
```

使用 Python 3.11 或更高版本，安装 `websockets` 10–13 和 OpenSSL 命令行工具后，可运行本地回环重连测试：

```sh
python tests/reconnect.py build/linux/wushang-agent
python tests/multi.py build/linux/wushang-agent
# Windows 使用：python tests/reconnect.py build/wushang-agent.exe
```

测试仅监听本地回环地址，在临时目录生成短期证书，验证同一进程连续断线三次后仍能重新连接并上报状态。多服务器测试还验证 HTTPS 配对、同时上报、菜单状态及运行时增删改。

进程控制回归测试需以普通用户运行，并安装匹配的 `protoc` 和 Python `protobuf` 包。测试会启动并结束一个临时 Python 子进程，验证开关授权和撤销。

```sh
protoc -I protocol --python_out=build/linux protocol/wushang.proto
PYTHONPATH=build/linux python tests/process_control.py build/linux/wushang-agent
```

## 协议开发

v2 协议源文件为 [`protocol/wushang.proto`](../protocol/wushang.proto)。修改协议时，必须同步[无伤监控面板中的副本](https://github.com/CyL-Cly/wushang-panel/blob/master/protocol/wushang.proto)、重新生成两端代码、更新两端 `protocol/SHA256SUMS`，并验证 Hello 黄金样例 `0a020802`。

## 面板源码结构与测试

- **后端模块（`src/panel/`）**：按领域拆分为 `app/`（启动、CLI、内嵌前端资源）、`auth/`（安全入口、会话与权限）、`core/`（加密、迁移、审计、自签证书）、`tasks/`（持久化后台任务）、`dns/`（服务商适配、同步、记录、DDNS 与故障切换）、`ssl/`（证书解析与 ACME 签发部署）、`webserver/`（OpenResty / Nginx 版本管理与配置历史）、`sites/`（站点模型、设置、代理规则、渲染、WAF 与宝塔接管）以及 `api_*.cpp` 路由层。
- **前端工程（`panel-web/`）**：Vue 3 + TypeScript + Vite + Naive UI + Pinia，构建产物通过 `cmake/embed_web.cmake` 内嵌进 Linux 二进制。
- **数据库迁移**：位于 [`src/panel/core/migrations.cpp`](../src/panel/core/migrations.cpp)（`schema_migrations`，当前 v14）。向既有表新增列时必须使用 `addColumnIfMissing`，避免与历史建表语句冲突导致迁移事务回滚。
- **面板测试**：
  - C++ 单元测试：Linux 下随 `ctest --test-dir build/linux --output-on-failure` 执行（用例位于 `tests/panel.cpp`）；
  - 接口冒烟测试：`bash tests/panel_smoke.sh ./build/linux/wushang-agent`（默认使用独立临时数据目录和 18999 端口）；
  - 前端端到端测试：`npm --prefix panel-web test`（Playwright）。

## 发布

在仓库根目录运行 `.\release.ps1`，用 `-Platform` 指定目标平台。单平台命令、密钥配置和镜像维护见 [CI 与发布指南](release.md)。
