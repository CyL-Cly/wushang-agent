# Wushang Agent

Wushang Agent 是 [Wushang Panel](https://github.com/CyL-Cly/wushang-panel) 的跨平台监控客户端，使用 C++20 实现。它采集主机、进程、性能、服务、启动项和网络连接信息，并通过 HTTPS/WSS 与面板通信。

Agent 可以同时主动连接本地配置的多台面板，各自配对、订阅、上报和断线重连，不开放监听端口，不提供命令解释器、文件传输或通用远程任务。

> [!WARNING]
> v2 协议与旧版 Go Agent、旧密钥及旧配置不兼容，只能连接 Wushang Panel v2。

## 功能

- 主机状态：CPU、内存、磁盘、网络、系统与运行状态。
- 按需订阅：进程、性能、服务、启动项、网络连接及历史数据。
- 服务探测：HTTP、HTTPS、TCP 和 ICMP（当前支持 IPv4）。
- 跨平台服务：Windows 服务、Linux systemd、OpenWrt procd。
- 安全配对：使用十分钟有效的一次性配对码，为每台设备生成独立凭据。
- 本地授权：默认只读。开启远程控制后，管理员可结束进程、启停和重启服务、管理服务自启动。Windows x64 还支持手动安装千问办公。
- 隐私保护：仅在打开相应详情或观察页面时采集进程明细，进程和连接数据不写入 Flash。

## 支持平台

| 平台 | 架构 | 服务管理 | 说明 |
| --- | --- | --- | --- |
| Windows | x64 | Windows 服务 | 使用 MSVC 与 vcpkg 构建 |
| Linux | x86_64 | systemd | 已在 Ubuntu 24.04 LTS 验证；运行库须与构建环境兼容 |
| OpenWrt 系列 | ARM64 | procd / ubus | 面向 OpenWrt 25.12；已在 ImmortalWrt 25.12.2 实测，其他固件仍需验证 ABI |

Windows 通过 PDH 与 DXGI 按适配器 LUID 匹配 GPU 使用率和专用显存，并读取驱动公开的 WDDM 温度。Linux 同时读取 thermal 和 hwmon 温度传感器。缺少驱动支持的读数保持未知。

详细验证范围及未验收项见 [Linux 验证记录](docs/linux-validation.md) 和 [OpenWrt 验证记录](docs/openwrt-validation.md)。

## 快速开始

### 1. 准备程序与配置

从受信来源获取对应平台的软件包，校验 `SHA256SUMS`，再解压到只有本地管理员可写的独立目录。

Windows 直接运行程序即可打开监控菜单。Linux 和 OpenWrt 请使用 `setup`。Linux 无参数启动会打开独立的服务器面板并监听网络端口。未安装时使用程序旁的 `config.toml`。管理已安装的服务时，请以管理员或 root 身份运行安装目录中的 Agent。Windows 使用安装目录中的配置，Linux 和 OpenWrt 使用 `/etc/wushang/config.toml`。

```powershell
.\wushang-agent.exe
```

```sh
./wushang-agent setup
```

| 选项 | 操作 |
| --- | --- |
| A 增加服务器 | 输入面板 HTTPS 地址和一次性配对码。可以多次添加，端口默认 443。 |
| B 删除服务器 | 输入编号并确认，断开该连接并移除本地凭据。请在对应面板撤销节点。 |
| C 修改服务器 | 选择编号并用新配对码重新配对。配对失败保留原配置。更换地址时关闭管理权限并清空私网探测授权。 |
| D 启动服务 | 启动已安装的系统服务。独立配置在当前窗口运行，退出菜单会停止该实例。 |
| F 远程控制开关 | 单台服务器输入 F 回车即可在「只读」和「可控」之间切换。多台时列表显示各自的状态，输入 F 后再选服务器编号。 |
| U 卸载软件 | 输入 YES 确认后停止并移除已安装的服务及程序，保留配置和凭据。Windows 可能需要重启后才能清理运行中的程序。 |

切换后自动保存该服务器的 `management` 设置，无需重新配对。运行中的 Agent 会自动重连该面板。在浏览器的任务管理器中展开应用分组，选中单个进程即可查看可用操作。

> [!WARNING]
> 升级后，已设置 `management = true` 的面板会获得进程、服务和服务自启动的管理权限，包括以系统账户运行的进程。旧配置中的 `processes` 和 `services` 列表不再生效。若不希望扩大权限，请在升级前切回只读。

输入 D 并回车后，菜单会自动更新连接状态。只有收到面板的会话确认后才显示「已连接」。按回车可重新读取服务器列表，按 Q 退出菜单。运行中的新版 Agent 每秒检查配置变化，只更新受影响的连接。删除最后一台后等待新增服务器。

旧单服务器配置和 `device.token` 可直接使用。首次成功编辑时，菜单将配置转换为 TOML 的 `[[servers]]` 数组。每项独立保存地址、CA、远程控制开关和凭据文件名，新增服务器默认只读。凭据文件为 `device.token` 或 `device-` 加 16 位十六进制字符及 `.token` 后缀，均与配置保存在同一目录。需要为新增服务器指定私有 CA 时，可在第一个 `[[servers]]` 之前设置顶层 `ca` 作为添加时的默认值。

服务安装或手工编辑场景可复制 `config.example.toml` 为 `config.toml`，至少修改 `host` 和 `port`：

```toml
host = "monitor.example.com"
port = 443
management = false

# 自签名证书或系统无法找到信任库时，填写本机受信 CA 的绝对路径。
# ca = "/absolute/path/to/issuer.pem"

interfaces = []
disks = []
private_targets = []
```

`host` 只填写主机名，不要附加 URL 路径。证书必须匹配主机名，不能使用跳过证书校验的方式部署。完整示例见 [config.example.toml](packaging/config.example.toml)。

### 2. 在面板创建配对码

登录 Wushang Panel，在服务器列表选择「添加服务器」，填写名称并生成一次性配对码。配对码有效期为十分钟，只在设备本地输入，不要写入 URL、配置文件、脚本或日志。

### 3. 选择一种运行方式

**前台验证**

```powershell
# Windows
.\wushang-agent.exe pair .\config.toml
.\wushang-agent.exe run .\config.toml
```

```sh
# Linux / OpenWrt
./wushang-agent pair config.toml
./wushang-agent run config.toml
```

单服务器配置可用 `pair` 从标准输入读取配对码，并原子替换该服务器对应的凭据文件。多服务器配置请在菜单中使用 C 选择要重新配对的服务器。重复使用新的一次性配对码可重新配对；配对失败不会覆盖已有凭据。

**安装为系统服务**

先退出独立运行的实例。首次安装会复制已配对的配置和对应凭据。只有一台且未配对时，安装器会提示输入配对码。重新安装优先沿用安装目录中保留的配置。请在包含程序、`config.toml` 和安装脚本的软件包目录中运行安装器。

```powershell
# Windows：管理员 PowerShell
.\install.ps1

# 卸载；配置和凭据保留在 Program Files\WushangAgent
.\install.ps1 -Uninstall
```

```sh
# Linux 安装（交互式询问是否启用服务器面板；也可用 --panel / --no-panel 或 WUSHANG_PANEL=0|1）
sh install.sh

# Linux 显式启用服务器面板 / 仅安装监控服务（root）
sh install.sh --panel
sh install.sh --no-panel   # 等价于 sh install.sh monitor
WUSHANG_PANEL=0 sh install.sh

# OpenWrt 安装监控服务（root）
sh install.sh

# 卸载；配置和凭据保留在 /etc/wushang
sh install.sh uninstall
```

不要同时运行使用同一组凭据的独立实例与系统服务。请妥善保护解压目录中保留的凭据。设备永久下线时，先在面板撤销节点，再由设备管理员清除保留的配置和凭据。

## 自动更新（2.1.0 起）

已安装的 v2 服务需要先手工升级一次：校验并解压新版完整包，在解压目录以管理员执行 Windows 的 `.\install.ps1 -Upgrade` 或 root 执行 Linux / OpenWrt 的 `sh install.sh upgrade`。保留原配置和配对凭据。只替换程序不会安装定时任务。

服务安装后默认启用本机定时更新。Windows 计划任务在安装约 10 分钟后首次检查，此后每 6 小时一次。OpenWrt 更新服务启动 10 分钟后首次检查，之后每次检查结束再等 6 小时。Linux 的 systemd 定时器从开机 10 分钟起触发，之后每 6 小时检查，另有最多 15 分钟的随机延迟。停止服务或前台独立运行时不会自动安装更新。

2.1.3 起，已配对面板的管理员也可以点击「检查更新」。所有面板共用每分钟一次的限制。检查独立于进程管理开关，发现更高版本时会请求本机更新服务执行升级。独立运行的程序仅提示可用版本。在 config.toml 顶层、任意表之前设置 `auto_update = false` 可同时关闭自动更新和面板发起的检查。运行 `wushang-agent version` 查看当前版本，`wushang-agent check-update` 只查询并验证最新版本。

更新源固定为 CNB runner_action/wushang-agent 的最新正式发布，面板不能指定版本、下载地址或执行参数。仅接受 Ed25519 签名有效、平台匹配、版本更高且大小和 SHA-256 一致的程序。替换前检查新程序能否启动并读取配置，重启服务失败时尝试恢复上一版。自动更新只替换可执行文件。更新安装脚本或服务单元需重新运行升级命令。

2.1.x 的 Linux x64 包需要 glibc 2.38 及以上、libcurl、OpenSSL 3、SQLite 3、libcap 和 libsystemd。OpenWrt ARM64 包针对 25.12.2，需要匹配的 libubus、libubox、libblobmsg-json、libjson-c、libcurl、OpenSSL 3 和 CA 证书。

发布维护者将三端压缩包放在 `dist/v<版本>/`，运行 `.\packaging\sign-release.ps1 -Version <版本>`，将该目录中的压缩包、bin、manifest 和 SHA256SUMS 一同发布。签名私钥仅保存在本机受保护的 `.signature/`，需单独安全备份。

## SSH 登录采集

管理员在面板服务器详情的「SSH 登录」中按服务器启用。每个配对面板独立控制，默认关闭，与网站访问 IP 统计、远程管理开关相互独立。启用后每 10 秒检查成功登录，传送时间、账号、来源 IP、来源端口和认证方式。不会上传整行日志、密码或密钥指纹。登录 IP 的归属地由面板离线解析。

- Linux 优先读 systemd journal 中的 sshd、sshd-session、sshd-auth 和 dropbear。无可用 journal 时读取 /var/log/auth.log 或 /var/log/secure 当前文件末尾最多 4 MiB。
- Windows 读取 OpenSSH/Operational 事件日志。OpenWrt 读取 /sbin/logread 环形日志。
- 需要服务账号能读取对应日志，并保持系统时钟同步。断线重连最多补采 24 小时，受源日志保留范围限制。无法读取时在面板显示提示。当前仅识别标准成功登录格式和不含空格的可打印 ASCII 账号。

## 网站访问 IP

默认关闭。已配对的面板管理员可以在服务器详情的「访问 IP」直接开启功能，无需本地 management 权限。启用面板共享整机的 IP、累计次数、地区和访问时间。只有已启用且连接中的面板会接收结果。断线时保留该面板最近下发的设置，继续按小时处理，重连后补报。全部关闭或移除配对后停止处理，保留读取进度。面板无法指定读取路径，也不会收到原始日志。

首次扫描现存未压缩访问日志，以后每小时处理新增完整行。自动发现常用 Nginx、Apache、宝塔目录及 IIS W3C 日志。配置解析支持静态文件路径、文件名通配符和简单的按空格分列格式，不执行配置脚本、动态路径或日志管道。没有可解析时间的记录按采集时间统计。反向代理应在 Web 服务器中配置可信上游并记录正确的客户端地址。

可在配置顶层添加以下可选配置，多面板时放在第一个 [[servers]] 之前。paths 支持绝对路径、文件名通配符、目录或服务器配置文件。

```toml
[access]
paths = ["/srv/www/*.log", "/opt/nginx/conf/nginx.conf"]
# data_dir = "/mnt/storage/wushang"
```

Windows 默认使用配置目录下的 access-data，Linux 和 OpenWrt 默认使用 /var/lib/wushang。systemd 安装需使用新版服务单元以允许状态目录写入。自选目录需保证服务可写、仅管理员可访问。OpenWrt 建议指定持久化外置存储，避免内存盘重启丢失或频繁写入闪存。

在线模式向 AA1 发送待查公网 IP，每秒一次，每小时最多 1000 个。超过上限时整轮使用离线库，直到管理员手动切回。任何已启用面板选择离线时优先离线，即使该面板断线或 Agent 重启。离线库按需下载，国内优先 gh-proxy.com，国外优先 GitHub。支持手工将 ip2region v3.18.0 的 data/ip2region_v4.xdb 与 data/ip2region_v6.xdb 放到数据目录，两者合计约 46 MiB。校验失败保留统计，下次重试。

## Linux 服务器面板

Linux 版无参数运行或执行 `sh install.sh`（交互选择启用面板或传入 `--panel` / `WUSHANG_PANEL=1`）会启动独立的服务器管理面板。仅需监控时，请使用 `run` 或 `sh install.sh monitor`（等价于 `--no-panel` / `WUSHANG_PANEL=0`）。已有监控服务自动升级后仍以 `run` 启动。

```sh
wushang-agent --bind 127.0.0.1 --port 8888
```

- root 默认数据目录为 `/var/lib/wushang/panel`，普通用户为 `./wushang-panel-data`。首次启动会自动生成随机监听端口（`10000–32000`，避开 `10080` 并探测空闲端口）、随机管理员用户名、随机初始密码和随机安全入口，并持久化到数据库（已有实例升级后保持原有端口和账号不变）。用 `wushang-agent info` 查看入口、端口和账号。初始用户名与密码写入 `<data-dir>/data/initial-password.txt`，首次登录后请修改密码并删除该文件。忘记密码可用 `wushang-agent reset-password` 重置。
- 面板自身支持在「设置 → 面板设置」修改监听端口/地址、名称、会话超时，以及填入 PEM 证书与私钥启用面板 HTTPS（证书内容会保存到数据目录，而非引用服务器上的文件路径）。
- 推荐以 systemd 常驻运行（示例）：

```ini
[Unit]
Description=Wushang Server Panel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/wushang-agent
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

功能范围（对标宝塔常用运维能力，全部在真实 Linux 主机上执行）：

- 网站：静态站点与反向代理站点、域名管理、URL 重写、自定义配置规则、站点启停/重载/删除、自定义 server 配置与恢复、访问/错误日志与访问统计。
- SSL：一键自签名证书、Let's Encrypt（acme.sh）、粘贴自定义 PEM 证书、强制 HTTPS、证书到期信息；站点 SSL 页签可直接「申请证书」跳转证书中心并预填匹配的托管域名与 DNS 账号，签发中列表自动刷新。
- Web 服务器：OpenResty 与 Nginx 源码编译安装（版本可选上游发布版本，编译模块可勾选，含 stream / http_v2 等常用开关；另有 Brotli 压缩、VTS 流量统计、缓存清理、静态资源合并、RTMP 等常用扩展模块，OpenResty 已内置的 echo / headers-more / set-misc 仅 Nginx 可选；支持「添加模块」：服务器上的源码目录绝对路径或 `.tar.gz` / `.tgz` / `.zip` 下载地址，编译时自动下载解压并追加 `--add-module`；软件商店的安装对话框同样支持版本与模块选择）、启动/停止/重启、一键切换默认 Web 服务器并自动迁移站点配置。
- WAF：基于 OpenResty + Lua 的站点级 WAF，SQL 注入 / XSS / 路径穿越 / 命令注入 / 扫描器 UA 规则、自定义正则、CC 限流、IP 黑白名单（支持 CIDR）、拦截日志。
- 文件管理：目录浏览、在线编辑、上传/下载、重命名、权限修改、压缩/解压（zip / tar.gz）、递归搜索、回收站与恢复。
- 监控：CPU / 内存 / 磁盘 / 网络 / IO 概览与历史曲线（后台采样）、进程列表与结束进程、TCP 连接。
- 软件商店：Node.js 多版本安装与卸载、Node 项目（systemd 服务）创建/启停/日志/删除、Redis、Docker（容器/镜像/网络/卷/Compose 项目管理）、SSH/数据库/系统常用工具与系统服务管理。
- 计划任务：cron 任务增删改、启停、立即执行、运行日志（写入 `/etc/cron.d/wushang-panel`）。
- 安全：安全扫描、UFW 防火墙开关与规则管理、SSH 配置修改（备份 + `sshd -t` 校验 + reload）、Fail2ban  jail 查看与封禁/解封、登录记录。
- 日志、在线终端（WebSocket PTY）、面板备份与恢复、多用户与只读账号。
- 域名：DNS 解析提供商账号管理（Cloudflare、DNSPod、阿里云 DNS、腾讯云 DNS、GoDaddy、华为云 DNS 及其它 acme.sh 插件），自动查询账号下的域名，为域名申请「泛域名 + 主域名」合一的单张 SSL 证书（acme.sh DNS-01），证书落盘到面板证书目录、自动续期（cron）、一键套用到站点；另含站点域名解析检测与 `/etc/hosts` 编辑。
- 其它：SMTP 邮件通知、全局任务中心（异步安装/编译/签发/同步/拉取镜像/计划任务执行等任务的进度与实时日志，发起后自动打开并展开对应任务）、面板备份与恢复（恢复后面板自动重启）。

不包含 PHP / MySQL / FTP / WordPress 一键部署及完整邮件服务器；邮件功能仅用于 SMTP 发送通知。需要 root 权限运行（文件管理、防火墙、systemd、服务安装等系统操作依赖 root）。Linux 构建会打包面板页面资源；Windows 与 OpenWrt 构建不包含面板。

## 从源码构建

首次构建会下载并校验 TinyXML2 11.0.0。Windows 和 OpenWrt 另静态编译 SQLite 3.50.4，Linux 需要带 JSON 支持的 SQLite 3 开发包（Debian 系为 libsqlite3-dev）。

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

准备 C++20 编译器、CMake、Ninja、pkg-config、binutils、zlib、libcap、libwebsockets、libcurl 7.85 或更高版本、OpenSSL、Protobuf（含匹配的 `protoc`）、toml++ 和 GoogleTest。需要 systemd 启动页及服务支持时，还应安装 libsystemd 开发包。

```sh
sh build.sh
```

脚本会校验协议摘要、运行 CTest、检查安装后的程序并生成 `dist/wushang-agent-linux-amd64.tar.gz`。

### OpenWrt 网络仪表盘

配对后，支持 `openwrt-dashboard-v1` 的 Dashboard 会自动启用只读采集。管理员进入该节点即可查看仪表盘。Agent 每 5 秒汇总网络与系统指标，使用 iwinfo 关联表识别无线终端，使用网桥转发表、端口和邻居状态估算有线终端。DHCP 租约只补充地址和名称。有线设备休眠或网桥记录老化可能影响判定。无线关联表不可用时会提示数据未知。

配对连接断开后继续采集，重连时补传上下线事件。队列仅存于路由器内存，最多 1 小时或 8192 条，先达到的上限生效。Agent 重启、队列溢出或采集失败时，无法确认的时段显示为未知。客户端档案和历史保存在各自的 Dashboard，多面板共用采集器，分别确认上报进度。

### OpenWrt 快捷远程开机

升级 Dashboard 和 OpenWrt Agent 后，管理员在节点详情的「仪表盘 → 快捷远程开机」打开配置教程，选择有线设备或手填网卡 MAC。电脑需保持供电，并在固件和网卡设置中开启魔术包唤醒。先测试睡眠唤醒，再根据硬件支持测试关机唤醒。

配对即允许该面板管理员唤醒主 LAN 设备，无需开启远程控制。只配对可信面板。快捷方式按节点保存在 Dashboard，路由器无需安装 etherwake 或开放公网端口。Agent 通过 ubus 解析逻辑网络 `lan`，在对应接口发送二层广播，需要原始套接字权限。无法识别主 LAN 时停止发送。

魔术包发出后，Agent 最多等待 90 秒，在主 LAN 内用已知 IPv4 和 MAC 核对 ARP 应答。没有可用 IPv4 时仍能发送，在线状态可参考设备列表。局域网在线可能有缓存延迟，不能证明操作系统已启动。重复发送需间隔 10 秒。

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

## 手动安装千问办公

从 2.1.4 起，Windows x64 Agent 允许已配对且开启远程控制的面板管理员手动安装千问办公。已有的 `management = true` 配置也会授予此权限。只读设备拒绝安装。

Agent 从 `assets.qwenwork.cn` 的固定地址下载最新版 x64 安装包，在配置目录下临时存放。下载上限 1 GiB，超时 15 分钟。Windows 验证 Authenticode 签名、发布者组织 DingTalk Technology Co., Ltd. 和产品名 QwenWorkCN。启动前再次核对连接和本机授权。服务在会话 0 中使用 `/S /allusers`，桌面进程使用 `/S`。安装程序退出后清理临时文件。各面板共用一个安装任务名额。

## 本地安全边界

- `management = false` 为默认值，禁用进程、服务、自启动管理和远程安装。OpenWrt 主 LAN 唤醒单独授权给已配对面板的管理员。
- `management = true` 允许管理进程、服务和服务自启动，无需逐项授权。Agent 自身、系统关键进程和受保护服务仍保留保护。执行前会复核会话和目标身份，实际操作取决于系统权限及对象状态。
- Windows 的注册表 Run 项、启动文件夹和计划任务仅供查看。已禁用的服务可在「启动」页启用后再启动。
- `private_targets` 只接受完整的 URL、TCP 主机与端口或 ICMP 主机，不支持网段和通配符；默认不允许访问私网与特殊地址。
- `interfaces` 和 `disks` 用于明确统计范围。VPS、桥接和隧道环境应避免重复累计流量。
- 操作结果未知时不会自动重试，应先在面板刷新并核对实际状态。

更多安全注意事项见 [SECURITY.md](SECURITY.md)。

## 协议开发

v2 协议源文件为 [`protocol/wushang.proto`](protocol/wushang.proto)。修改协议时，必须同步 Panel 中的副本、重新生成两端代码、更新两端 `protocol/SHA256SUMS`，并验证 Hello 黄金样例 `0a020802`。

## 许可与来源

本项目是基于 Nezha Monitoring Agent 的二次开发版本，不是 Nezha 官方发布版。许可与修改说明见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
