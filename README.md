# 无伤 Linux 服务器管理面板与 Wushang Agent

同一个 `wushang-agent` 程序在 Linux 上提供两种运行方式。Windows 和 OpenWrt 仅提供监控客户端。

| 使用场景 | 从这里开始 |
| --- | --- |
| 在浏览器管理本机的网站、证书、文件、终端和 Docker | [安装无伤 Linux 服务器管理面板](#无伤-linux-服务器管理面板)，无需先配对 |
| 将设备状态上报到[无伤监控面板](https://github.com/CyL-Cly/wushang-panel) | [配对并运行监控客户端](#接入无伤监控面板)（Linux 仅监控模式） |
| 维护已有实例 | [面板维护与恢复](docs/linux-panel.md#维护与故障恢复) · [DNS 自动化](docs/dns-automation.md) · [Agent 更新](#agent-更新) |
| 参与开发 | [构建、测试与协议](docs/development.md) · [安全说明](SECURITY.md) |
| [编译发布包](docs/release.md) | Linux（含服务器管理面板）和 OpenWrt 用 GitHub Actions，Windows 在本机编译。[Go Dashboard](https://github.com/CyL-Cly/wushang-panel#从源码构建) 在本机编译。 |

如果解压包中没有 `docs/` 目录，可在[源码仓库](https://github.com/CyL-Cly/wushang-agent)查看完整文档。

手动安装时，请从受信来源获取与平台匹配的完整包，核对 `SHA256SUMS`，解压到只有管理员可写的目录。

## 无伤 Linux 服务器管理面板

> **升级注意：** 新版默认启用 SSH 后量子混合 KEX，旧客户端可能无法登录。升级前请核对客户端算法并保留带外访问，详见 [SSH 后量子密钥交换兼容性](docs/linux-panel.md#升级前必读ssh-后量子密钥交换兼容性)。

### 功能预览

[跳到安装与首次登录](#安装与首次登录) · [查看使用指南](docs/linux-panel.md)

![无伤 Linux 服务器管理面板首页，显示主机负载、磁盘空间、网站、容器与实时流量](docs/screenshots/home.png)

首页汇总单台主机的资源、网站和服务状态。所有截图均使用模拟数据，展开下方分组可查看各功能界面。

<details>
<summary>主机监控、文件与终端</summary>

**主机监控**　对照 CPU、内存、网络和磁盘曲线，查看进程占用。

![主机监控界面](docs/screenshots/monitor.png)

**文件管理**　浏览站点目录，查看文件权限、属主和修改时间。

![文件管理界面](docs/screenshots/files.png)

**终端**　在浏览器中查看磁盘容量和服务状态。

![终端界面](docs/screenshots/terminal.png)

</details>

<details>
<summary>网站、Web 服务器与 WAF</summary>

**网站列表**　按类型和运行状态筛选站点，检查 HTTPS 和 WAF 的启用情况。

![网站列表界面](docs/screenshots/sites.png)

**新建站点**　填写域名和网站目录，可同时为托管域名创建解析记录。

![新建站点界面](docs/screenshots/create.png)

**Web 服务器**　查看 Nginx 的连接数、运行版本和可回退版本。

![Web 服务器界面](docs/screenshots/webserver.png)

**网站防护**　在 OpenResty 上配置拦截规则、CC 限速和 IP 黑白名单，查看拦截日志。

![网站防护界面](docs/screenshots/waf.png)

</details>

<details>
<summary>DNS 账号、托管域名与解析记录</summary>

**DNS 账号**　查看服务商、账号用途和最近同步时间。

![DNS 账号界面](docs/screenshots/dns.png)

**托管域名**　检查权威解析状态、记录数和证书签发状态。

![托管域名界面](docs/screenshots/zones.png)

**DNS 解析**　查看各主机记录的类型、目标和 TTL。

![DNS 解析界面](docs/screenshots/records.png)

</details>

<details>
<summary>动态解析、健康检查与故障切换</summary>

**动态域名解析**　查看 IPv4 和 IPv6 更新规则、最近地址与执行结果。

![动态域名解析界面](docs/screenshots/ddns.png)

**解析监控**　按策略核对探测目标、响应时间和 HTTP 状态码。

![解析监控界面](docs/screenshots/health.png)

**故障切换**　对照主备地址与当前生效地址，查看健康状态和切换方式。

![故障切换界面](docs/screenshots/failover.png)

</details>

<details>
<summary>SSL 证书申请、部署与续期</summary>

**申请证书**　选择 DNS 账号、域名、证书颁发机构和密钥类型。

![申请证书界面](docs/screenshots/issue.png)

**证书列表**　查看到期时间、已部署站点数和自动续期状态。

![证书列表界面](docs/screenshots/ssl.png)

</details>

<details>
<summary>软件商店、Docker 与系统服务</summary>

**软件商店**　浏览托管应用和运行环境，查看当前安装版本。

![软件商店界面](docs/screenshots/software.png)

**Docker 容器**　核对镜像、端口映射和网络，打开容器日志。

![Docker 容器界面](docs/screenshots/docker.png)

**系统服务**　检查 systemd 服务的运行状态和开机自启设置。

![系统服务界面](docs/screenshots/services.png)

</details>

<details>
<summary>计划任务、后台任务、日志与备份</summary>

**计划任务**　查看定时表达式和上次执行结果。

![计划任务界面](docs/screenshots/cron.png)

**后台任务**　按任务查看安装、签发和备份进度。

![后台任务界面](docs/screenshots/tasks.png)

**日志查看**　选择站点访问日志，按关键字过滤请求记录。

![日志查看界面](docs/screenshots/logs.png)

**备份恢复**　按时间选择面板备份，下载或恢复指定版本。

![备份恢复界面](docs/screenshots/backup.png)

</details>

<details>
<summary>安全、账号与面板设置</summary>

**主机安全**　查看防火墙放行规则、SSH 登录策略和 Fail2Ban 状态。

![主机安全界面](docs/screenshots/security.png)

**账号管理**　区分管理员和只读账号，查看最近登录时间。

![账号管理界面](docs/screenshots/accounts.png)

**面板设置**　配置面板名称、监听地址、端口和 HTTPS。

![面板设置界面](docs/screenshots/settings.png)

</details>

### 安装与首次登录

在使用 systemd 的 Linux x86_64 主机上准备 `curl`、`openssl`、`tar`、`sha256sum` 和 `awk`。面板默认监听所有地址并开启 IPv6（双栈 `::`，IPv4 与 IPv6 均可访问；主机无 IPv6 时自动回退到 `0.0.0.0`），请先限制管理端口的访问来源。可在「设置 → 启用 IPv6 监听」关闭 IPv6。首次安装用 root 任选以下一种方式，无需配对码。

**在线安装**（在只有管理员可写的目录执行）

```sh
curl -fsSL https://raw.githubusercontent.com/CyL-Cly/wushang-agent/main/packaging/install-panel.sh -o install-panel.sh && sh install-panel.sh
```

[独立安装脚本](packaging/install-panel.sh) 会下载 GitHub 上的 Linux 最新正式版，验证 Ed25519 签名、安装包大小和 SHA-256 后安装面板。已有 Agent 或面板时脚本会退出，升级请参阅[面板维护与恢复](docs/linux-panel.md#维护与故障恢复)。

**离线安装**（在 Linux 完整包解压目录执行）

```sh
sh install.sh --panel
```

1. 安装脚本启动 `wushang-agent.service`，检查健康状态并打印登录信息。可用 `wushang-agent info` 再次查看登录地址。首次启动默认启用 HTTPS，生成随机安全入口、管理员用户名和密码，端口从 10000–32000 的空闲端口中随机选取，跳过 10080。
2. 使用包含安全入口的完整地址登录。初始账号和密码保存在 `/var/lib/wushang/panel/data/initial-password.txt`。首次登录后立即改密，确认初始密码文件已移除。忘记密码可执行 `wushang-agent reset-password`。
3. 在「设置 → 面板设置」核对监听地址、端口、名称和会话超时。默认使用自签名证书，可在设置中填入受信的 PEM 证书和私钥。证书内容会保存到数据目录。

接下来可按[使用指南](docs/linux-panel.md)部署网站、接管宝塔站点、添加软件源或检查服务状态。

### 启动方式与监控共存

- Linux 无参数运行 `./wushang-agent` 会启动管理面板。临时仅在本机监听可用 `./wushang-agent --bind 127.0.0.1 --port 8888`。root 默认数据目录为 `/var/lib/wushang/panel`，普通用户为 `./wushang-panel-data`。系统管理操作需要 root 权限。
- Linux 执行 `sh install.sh` 时，交互终端会询问是否启用面板。非交互安装默认启用，亦可显式指定 `WUSHANG_PANEL=1` 或 `WUSHANG_PANEL=0`。仅需监控时使用 `sh install.sh monitor` 或 `sh install.sh --no-panel`。
- 两种模式共用同一个系统服务。面板启动时，如果 `/etc/wushang/config.toml` 中已有服务器且每台都已配对，会同时启动监控上报。标准安装的 Linux 面板可在浏览器顶部栏「检查更新」在线升级，离线或更新脚本/服务单元使用 `sh install.sh upgrade`（原监控服务保留监控模式），详见[面板维护与恢复](docs/linux-panel.md#维护与故障恢复)。

## 接入无伤监控面板

Wushang Agent 是 C++20 监控客户端，可同时主动连接多个无伤监控面板，分别配对、订阅和上报。仅监控模式通过 HTTPS/WSS 对外连接，不开放管理端口。v2 协议与旧版 Go Agent、旧密钥和旧配置不兼容。

### 1. 生成一次性配对码

在无伤监控面板选择「添加服务器」，填写名称并点击「生成安装命令」。命令中的配对码由 64 个十六进制字符组成，十分钟内有效，仅可使用一次。请勿将命令或配对码写入配置、脚本或日志。

- **新设备一键安装**。选择对应平台，在目标设备按提示执行完整命令，回到无伤确认设备在线。Linux 一键命令默认同时启用管理面板，仅需监控时请使用下方的手动配对步骤。
- **手动配对**。从命令中单独取出配对码，使用下方菜单或命令行。已用一键命令完成安装的设备可以跳过后续步骤。

### 2. 使用菜单配对

手动配对可选菜单或配置文件，完成其中一种即可。Windows 直接运行程序即可打开监控菜单。Linux 和 OpenWrt 请使用 `setup`。Linux 无参数启动会打开独立的服务器面板并监听网络端口。未安装时使用程序旁的 `config.toml`。管理已安装的服务时，请以管理员或 root 身份运行安装目录中的 Agent。Windows 使用安装目录中的配置，Linux 和 OpenWrt 使用 `/etc/wushang/config.toml`。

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

### 3. 使用配置文件配对（可选）

已通过菜单完成配对的设备可直接[安装监控服务](#4-安装监控服务)。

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

单服务器配置可用 `pair` 从标准输入读取配对码，并原子替换该服务器对应的凭据文件。多服务器配置请在菜单中使用 C 选择要重新配对的服务器。重新配对时请生成新的配对码，配对失败不会覆盖已有凭据。

### 4. 安装监控服务

先退出独立运行的实例。首次安装会复制已配对的配置和对应凭据。只有一台且未配对时，安装器会提示输入配对码。重新安装优先沿用安装目录中保留的配置。请在包含程序、`config.toml` 和安装脚本的软件包目录中运行安装器。

按平台选择一条命令。Windows 使用管理员 PowerShell，Linux 和 OpenWrt 使用 root 终端。

| 平台 | 安装监控服务 | 卸载服务并保留配置与凭据 |
| --- | --- | --- |
| Windows | `.\install.ps1` | `.\install.ps1 -Uninstall` |
| Linux | `sh install.sh --no-panel` | `sh install.sh uninstall` |
| OpenWrt | `sh install.sh` | `sh install.sh uninstall` |

卸载后，Windows 配置保留在 `Program Files\WushangAgent`，Linux 和 OpenWrt 配置保留在 `/etc/wushang`。

不要同时运行使用同一组凭据的独立实例与系统服务。请妥善保护解压目录中保留的凭据。设备永久下线时，先在面板撤销节点，再由设备管理员清除保留的配置和凭据。

## 监控功能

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

## Agent 更新

自动更新从 2.1.0 起提供。

早于 2.1.0 的 v2 服务需要先手工升级一次。校验并解压新版完整包，在解压目录以管理员执行 Windows 的 `.\install.ps1 -Upgrade` 或 root 执行 Linux / OpenWrt 的 `sh install.sh upgrade`。保留原配置和配对凭据。只替换程序不会安装定时任务。

仅监控模式按示例配置默认启用定时更新。Linux 面板模式首次安装且不存在配置文件时会写入 `auto_update = false`，即使定时器已启用也不会自动升级；管理员仍可在面板顶部栏「检查更新」手动检查并执行签名升级（见[在线检查与升级](docs/linux-panel.md#在线检查与升级标准安装)）。Windows 计划任务在安装约 10 分钟后首次检查，此后每 6 小时一次。OpenWrt 更新服务启动 10 分钟后首次检查，之后每次检查结束再等 6 小时。Linux 的 systemd 定时器从开机 10 分钟起触发，之后每 6 小时检查，另有最多 15 分钟的随机延迟。停止服务或前台独立运行时不会自动安装更新。

2.1.3 起，已配对面板的管理员也可以点击「检查更新」。所有面板共用每分钟一次的限制。检查独立于进程管理开关，发现更高版本时会请求本机更新服务执行升级。独立运行的程序仅提示可用版本。在 config.toml 顶层、任意表之前设置 `auto_update = false` 可同时关闭自动更新和面板发起的检查。运行 `wushang-agent version` 查看当前版本，`wushang-agent check-update` 只查询并验证最新版本。

更新源固定为 GitHub Releases（CyL-Cly/wushang-agent）。国内优先使用 `https://gh-proxy.com/` 前缀，海外优先直连 GitHub。下载失败时切换到另一条路径。旧版更新地址已失效，首次迁移请用对应平台的新版完整包手动升级。面板不能指定版本、下载地址或执行参数。仅接受 Ed25519 签名有效、平台匹配、版本更高且大小和 SHA-256 一致的程序。替换前检查新程序能否启动并读取配置，重启服务失败时尝试恢复上一版。自动更新只替换可执行文件。更新安装脚本或服务单元需重新运行升级命令。

Linux 面板的文件解压和远程自定义模块需要 `/usr/bin/python3` 及其标准库。解压仅创建普通文件和目录，不覆盖已有文件。官方应用商店已内置签名公钥。自建源的验签与风险确认详见[添加软件源](docs/linux-panel.md#添加软件源)。

Linux x64 包需要 glibc 2.38 及以上、libcurl、OpenSSL 3、SQLite 3、libcap、zlib 和 libsystemd（若未静态链接 Argon2 还需 libargon2）。OpenWrt ARM64 包针对 25.12.2，需要匹配的 libubus、libubox、libblobmsg-json、libjson-c、libcurl、OpenSSL 3 和 CA 证书。

## SSH 登录采集

管理员在面板服务器详情的「SSH 登录」中按服务器启用。每个配对面板独立控制，默认关闭，与网站访问 IP 统计、远程管理开关相互独立。启用后每 10 秒检查成功登录，传送时间、账号、来源 IP、来源端口和认证方式。不会上传整行日志、密码或密钥指纹。登录 IP 的归属地由面板离线解析。

- Linux 优先读 systemd journal 中的 sshd、sshd-session、sshd-auth 和 dropbear。无可用 journal 时读取 /var/log/auth.log 或 /var/log/secure 当前文件末尾最多 4 MiB。
- Windows 读取 OpenSSH/Operational 事件日志。OpenWrt 读取 /sbin/logread 环形日志。
- 需要服务账号能读取对应日志，并保持系统时钟同步。断线重连最多补采 24 小时，受源日志保留范围限制。无法读取时在面板显示提示。当前仅识别标准成功登录格式和不含空格的可打印 ASCII 账号。

## 网站访问 IP

仅 Windows 和 Linux 版支持。OpenWrt 版忽略旧配置中的 `[access]`，不再扫描网站日志、读写 `access.sqlite` 或下载 IP 归属地库。升级不会删除已有统计文件。SSH 登录采集仍可单独启用。

默认关闭。已配对的面板管理员可以在服务器详情的「访问 IP」直接开启功能，无需本地 management 权限。启用面板共享整机的 IP、累计次数、地区和访问时间。只有已启用且连接中的面板会接收结果。断线时保留该面板最近下发的设置，继续按小时处理，重连后补报。全部关闭或移除配对后停止处理，保留读取进度。面板无法指定读取路径，也不会收到原始日志。

首次扫描现存未压缩访问日志，以后每小时处理新增完整行。自动发现常用 Nginx、Apache、宝塔目录及 IIS W3C 日志。配置解析支持静态文件路径、文件名通配符和简单的按空格分列格式，不执行配置脚本、动态路径或日志管道。没有可解析时间的记录按采集时间统计。反向代理应在 Web 服务器中配置可信上游并记录正确的客户端地址。

可在配置顶层添加以下可选配置，多面板时放在第一个 [[servers]] 之前。paths 支持绝对路径、文件名通配符、目录或服务器配置文件。

```toml
[access]
paths = ["/srv/www/*.log", "/opt/nginx/conf/nginx.conf"]
# data_dir = "/mnt/storage/wushang"
```

Windows 默认使用配置目录下的 access-data，Linux 默认使用 /var/lib/wushang。systemd 安装需使用新版服务单元以允许状态目录写入。自选目录需保证服务可写、仅管理员可访问。

在线模式向 AA1 发送待查公网 IP，每秒一次，每小时最多 1000 个。超过上限时整轮使用离线库，直到管理员手动切回。任何已启用面板选择离线时优先离线，即使该面板断线或 Agent 重启。离线库按需下载，国内优先 gh-proxy.com，国外优先 GitHub。支持手工将 ip2region v3.18.0 的 data/ip2region_v4.xdb 与 data/ip2region_v6.xdb 放到数据目录，两者合计约 46 MiB。校验失败保留统计，下次重试。

## OpenWrt 网络仪表盘

配对后，支持 `openwrt-dashboard-v1` 的无伤监控面板会自动启用只读采集。管理员进入该节点即可查看仪表盘。Agent 每 5 秒汇总网络与系统指标，使用 iwinfo 关联表识别无线终端，使用网桥转发表、端口和邻居状态估算有线终端。DHCP 租约只补充地址和名称。有线设备休眠或网桥记录老化可能影响判定。无线关联表不可用时会提示数据未知。

配对连接断开后继续采集，重连时补传上下线事件。队列仅存于路由器内存，最多 1 小时或 8192 条，先达到的上限生效。Agent 重启、队列溢出或采集失败时，无法确认的时段显示为未知。客户端档案和历史保存在各自的无伤监控面板，多面板共用采集器，分别确认上报进度。

## OpenWrt 快捷远程开机

升级无伤监控面板和 OpenWrt Agent 后，管理员在节点详情的「仪表盘 → 快捷远程开机」打开配置教程，选择有线设备或手填网卡 MAC。电脑需保持供电，并在固件和网卡设置中开启魔术包唤醒。先测试睡眠唤醒，再根据硬件支持测试关机唤醒。

配对即允许该面板管理员唤醒主 LAN 设备，无需开启远程控制。只配对可信面板。快捷方式按节点保存在无伤监控面板，路由器无需安装 etherwake 或开放公网端口。Agent 通过 ubus 解析逻辑网络 `lan`，在对应接口发送二层广播，需要原始套接字权限。无法识别主 LAN 时停止发送。

魔术包发出后，Agent 最多等待 90 秒，在主 LAN 内用已知 IPv4 和 MAC 核对 ARP 应答。没有可用 IPv4 时仍能发送，在线状态可参考设备列表。局域网在线可能有缓存延迟，不能证明操作系统已启动。重复发送需间隔 10 秒。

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

## 许可与来源

本项目是基于 Nezha Monitoring Agent 的二次开发版本，不是 Nezha 官方发布版。许可与修改说明见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
