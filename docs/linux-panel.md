# 无伤 Linux 服务器管理面板使用指南

[安装与首次登录](../README.md#无伤-linux-服务器管理面板) · [DNS 自动化](dns-automation.md) · [安全说明](../SECURITY.md)

## 访问与账号

只读账号可以查看首页、监控历史和网络统计，也可以修改自己的密码和退出登录。进程参数、日志、会话、文件、计划任务、软件、容器和站点等管理信息仅管理员可读。登录默认按账号和 IP 分别累计失败次数，5 分钟内失败 5 次后暂停 15 分钟。限速期间的重试不延长封禁。

面板默认启用 HTTPS。关闭 HTTPS 时仅允许监听 `127.0.0.1` 或 `::1`，已有非回环 HTTP 配置启动后会收回到本机。升级前请先启用 HTTPS。登录响应通过 HttpOnly Cookie 建立会话，客户端应保留 Cookie，写操作继续发送 `X-Wushang: 1`。

安全解压和远程自定义模块依赖 `/usr/bin/python3` 及其标准库。解压会先在 `/tmp` 暂存最多 50000 个条目、8 GiB 内容，不保留归属和执行权限。目标必须没有同名文件或路径中的符号链接。空间不足等写入错误可能留下已创建的文件，重试前请检查目标目录。

## 部署第一个网站

1. 在「网站 → Web 服务器」检查当前服务。没有可用服务时，选择 Nginx 或 OpenResty 安装，到「后台任务」查看编译进度和日志。
2. 在「网站 → 全部网站」创建静态站点或反向代理站点，核对域名、网站目录或上游地址。确认域名已解析到目标主机。
3. 在「SSL 证书」申请证书或导入已有证书，部署到对应站点。验证域名与 HTTPS 访问正常后，再开启强制 HTTPS。

## 接管宝塔站点

在「网站 → 全部网站」找到带「宝塔」标记的站点。先备份网站文件和相关数据库，选择一个站点点击「接管」。无伤会备份配置和站点记录，接管成功后从宝塔移除对应站点记录及域名绑定，改由无伤管理并重载 Web 服务器。

**「接管全部」包含筛选条件之外的宝塔站点。** 批量操作时保持页面打开，逐站检查结果。失败时程序会尝试还原该站点。若提示自动还原不完整，请先按提示检查备份目录中的 `nginx.conf`、`site.conf` 和 `restore.sql`，核对配置、域名和访问状态后再继续。

## 添加软件源

面板已内置官方应用商店的 Ed25519 公钥，仅用于 `https://wushang.dagongren.tech/app-store/apps.json`。修改默认源的地址后，面板会按自定义源处理。

在「软件商店 → 商店源」添加 v2 目录的公网 HTTPS 地址，例如 `https://store.example.org/app-store/apps.json`，然后点击「同步商店」。不支持 IP 字面量、内网地址或重定向。

- 自定义源共用 `/etc/wushang/app-store.pub`（Ed25519，64 位十六进制）与 `/etc/wushang/app-store.pub.pq`（ML-DSA-65，3904 位十六进制）。请通过独立可信渠道向发布方获取公钥，核对后保存到对应文件，确保只有 root 可写。配置公钥后，签名缺失或验签失败会阻止执行。
- 默认策略要求目录同时通过 Ed25519 与 ML-DSA 验签：缺少后量子公钥或后量子签名时同步会被拒绝，并提示配置 `/etc/wushang/app-store.pub.pq`。只有在「安全中心 → 加密策略」里把应用商店降级为「仅经典签名」（需验证面板密码）后，才接受只有 Ed25519 的目录。

> **加密库兼容性：** 应用商店默认需要运行时 OpenSSL 支持 ML-DSA-65（通常为 OpenSSL 3.5 或以上）。升级前请在「安全中心 → 加密策略」检查 ML-DSA 能力；不支持时双签目录会拒绝同步（包括已携带后量子签名但无法验证的目录），不会自动退回 Ed25519。请升级系统支持的 OpenSSL/固件，再同步官方源。

- 没有配置公钥时仍可浏览，应用会标记为「来源未验证」。安装、更新或卸载前，请核对来源地址、脚本和 SHA-256，等待 5 秒后手动确认。脚本将以 root 身份运行，有修改系统或删除数据的风险。

同步失败时缓存仅供查看。执行前面板会重新下载目录，按上述规则验签并校验脚本摘要。脚本发生变化后需要重新确认。自建源请参阅[托管应用商店](https://github.com/CyL-Cly/wushang-panel/blob/master/docs/usage.md#托管应用商店)。

## 维护与故障恢复

### 升级前必读：SSH 后量子密钥交换兼容性

> **可能影响 SSH 登录。** 此版本首次启动时，若服务器的 OpenSSH 支持后量子混合 KEX，面板默认会将 `/etc/ssh/sshd_config` 的 `KexAlgorithms` 设置为服务器实际支持的后量子混合算法（`pq` 模式），不再提供仅经典 KEX。没有共同混合算法的旧 SSH 客户端将无法建立新的连接；这不意味着 SSH 用户/主机认证密钥本身已成为后量子签名。

- 升级前，在**每个用于管理服务器的客户端**运行 `ssh -Q kex`，确认至少支持一种与服务器相同的混合算法，例如 `mlkem768x25519-sha256`、`sntrup761x25519-sha512` 或 `sntrup761x25519-sha512@openssh.com`。
- 保存 `sshd_config` 的备份，确认面板 HTTPS 管理入口可用，并保留已有 SSH 会话及云厂商控制台/带外访问。升级后从另一个终端测试新 SSH 连接成功，再关闭旧会话。
- 启动时写入配置会先执行 `sshd -t` 验证，失败会尝试回滚；如果服务器没有支持的混合算法，面板不会修改 SSH 配置。校验通过不代表旧客户端一定兼容。
- 如需临时支持旧客户端，通过面板「安全中心 → 加密策略」将 SSH 改为「仅经典算法（legacy）」并验证面板密码；也可选择「混合兼容（hybrid）」若该选项可用。恢复连接后尽快升级客户端并恢复后量子策略。无法访问面板时使用已保留的带外控制台恢复原配置，再验证并重载 SSH 服务。

### 在线检查与升级（标准安装）

在面板顶部栏点击「检查更新」（或按 `Ctrl+K` 选择「检查面板更新」），面板会从 GitHub Releases 获取并校验 Ed25519 签名清单，与当前版本比较。

满足以下标准安装条件时，可直接在浏览器一键在线升级：

- 以 `root` 身份运行，程序位于 `/usr/local/bin/wushang-agent`，数据目录为 `/var/lib/wushang/panel`；
- 存在 `/etc/wushang/update.sh`，`/etc/systemd/system/wushang-agent.service` 为标准面板单元（`ExecStart=/usr/local/bin/wushang-agent`）；
- 系统提供 `systemd-run` 且 `wushang-agent.service` 处于运行状态。

点击升级后，面板会下载新版二进制、校验 SHA-256 并执行 `version` 与 `--help` 自检，再通过 `systemd-run` 调用 `/etc/wushang/update.sh panel-upgrade`。升级脚本停服后会将 `panel.db`（含 WAL/SHM）和面板证书快照到 `/var/lib/wushang/panel/data/upgrade.tgz`，替换程序并重启，最后检查 `wushang-agent health`，失败则自动回滚。

非标准安装（非 root、自定义 `--data-dir` / 安装路径或无 systemd 容器）会给出原因提示，需手动升级。**在线升级仅替换可执行文件**；若需更新 `install.sh`、`update.sh` 或 systemd 服务单元，仍需在新版完整包目录执行 `sh install.sh upgrade`。

### 命令行维护

下表适用于以 root 安装的默认实例。自行指定数据目录时，管理命令也要附加相同的 `--data-dir` 参数。

| 需要做什么 | 命令与影响 |
| --- | --- |
| 查找登录地址 | `wushang-agent info` 显示完整地址、安全入口、账号、数据目录和主密钥路径 |
| 检查运行状态 | `wushang-agent health` 检查面板服务，`wushang-agent doctor` 检查环境 |
| 查看服务日志 | `journalctl -u wushang-agent.service` |
| 忘记密码 | `wushang-agent reset-password` 重置主管理员密码，所有会话失效 |
| 更换安全入口 | `wushang-agent reset-entry` 生成新地址，旧地址和所有会话失效 |
| 网络访问被锁定 | 先从防火墙限制来源，再执行 `wushang-agent reset-network` 和 `systemctl restart wushang-agent`。该操作恢复默认监听（所有地址，默认开启 IPv6 双栈 `::`，无 IPv6 时回退 `0.0.0.0`），清除域名、授权 IP 和可信代理限制，恢复访问后需重新配置 |

升级前备份面板数据和站点资料。默认 root 实例的主密钥在 `/etc/wushang/master.key`，位于面板数据目录之外，请单独妥善备份。已有面板服务保持运行，在新版完整包目录执行 `sh install.sh upgrade`，完成后检查健康状态和网站访问。

## 功能索引

| 模块 | 常用操作 |
| --- | --- |
| 首页 | 展示服务器状态与公网 IP（自动过滤回环地址，悬停列表可逐个复制） |
| 网站 | 管理域名、重写规则、反向代理和自定义配置，识别并接管宝塔站点，查看访问统计、访问日志与错误日志 |
| Web 服务器 | 编译安装 OpenResty 或 Nginx，选择版本和模块，切换默认服务并迁移站点配置 |
| 域名与 SSL 证书 | 管理解析记录，通过 acme.sh DNS-01 申请同时覆盖主域名和泛域名的证书，配置续期并部署到站点 |
| WAF | 在 OpenResty 上配置站点规则、自定义正则、CC 限流和 IP 黑白名单，查看拦截日志 |
| 文件与终端 | 编辑、上传、下载、搜索、压缩和恢复文件，打开 WebSocket 终端 |
| 监控 | 查看 CPU、内存、磁盘、网络和 I/O 历史曲线，检查进程与 TCP 连接 |
| 软件与服务 | 管理 Node.js 多版本、Node 项目、Redis、系统服务和 Docker 容器、镜像、网络、卷及 Compose 项目 |
| 安全 | 检查登录记录，管理 UFW、SSH 配置和 Fail2ban 封禁 |
| 计划任务与后台任务 | 管理 `/etc/cron.d/wushang-panel` 中的任务，跟踪编译、签发、同步等任务进度与日志（任务完成后弹出 10 秒通知，可直达任务中心） |
| 面板管理 | 设置管理员和只读账号、SMTP 通知，在线检查与升级标准安装的面板，执行备份与恢复（恢复后面板自动重启） |

在「SSL 证书 → 申请证书」中可直接选择 ZeroSSL。使用 Let's Encrypt 正式签发时，如果 ACME 返回限流错误，面板会在同一次任务中改用 ZeroSSL 尝试一次，成功后沿用 ZeroSSL 续期。测试环境和普通 DNS 验证错误不会触发切换。已有有效证书时，若要立即更换颁发机构，需开启「强制重新签发」。

同一 CA 下，ECC 的不同曲线共用一个域名缓存目录，RSA 的不同密钥长度也共用一个。普通续期遇到同类密钥规格变化时，面板沿用已签发证书的规格。要从 P-256 切换到 P-384，请在申请时选择 P-384 并开启「强制重新签发」。如果上次申请只生成了密钥，尚未签发证书，面板会先将规格冲突的缓存移至同级的私有目录 `.key-backup-*`，再按所选规格申请。任务日志会显示备份位置。

未指定联系邮箱时，面板会按申请的主域名生成 `admin@域名`，批量申请时逐个生成。请确保相应邮箱能收信。首次向 ZeroSSL 申请时，[acme.sh 会使用邮箱注册账号](https://github.com/acmesh-official/acme.sh/wiki/ZeroSSL.com-CA)，之后复用该账号。

使用 Google Trust Services 时，在目标 Google Cloud 项目启用 Public CA API，执行 `gcloud publicca external-account-keys create`。在「SSL 证书 → CA 设置」填入 `keyId` 和 `b64MacKey`，保存后确认显示「已注册」。[Google 要求在 7 天内使用 EAB 凭据](https://cloud.google.com/certificate-manager/docs/public-ca-tutorial)。如果关闭立即注册，面板会加密保存待用的 HMAC，首次签发时完成注册。

注册成功后，签发和续期使用服务器上 `/www/server/wushang/acme/google` 中的 ACME 账号。迁移服务器时请安全备份这个目录并保留私钥权限。可在单次申请中选择 Google Trust Services，也可设为默认 CA。修改默认值不会替换已有证书的续期机构。Google Trust Services 和 ZeroSSL 目前仅支持正式环境。

编译 Web 服务器时可选择 stream、http_v2、Brotli、VTS、缓存清理、静态资源合并和 RTMP 等模块。OpenResty 已内置 echo、headers-more 和 set-misc，只有 Nginx 提供这些选项。「添加模块」接受服务器上的源码目录绝对路径或可信的 `.tar.gz`、`.tgz`、`.zip` 地址，构建时会追加 `--add-module`。

新装 OpenResty 默认编译 SSL、HTTP/2、HTTP/3、真实 IP、Stream TLS 预读、鉴权子请求、图片处理等模块。低于 1.25.0 的版本跳过 HTTP/3。安装脚本在切换版本前先用暂存目录中的二进制执行 `nginx -t`，检查 Lua 共享字典、访问和日志阶段的 Lua 指令以及所选的鉴权、TLS 配置。

首次安装启用 SSL 且内核版本不低于 1.19.4 时，面板在 `nginx/conf/wushang/http/0.sni_reject.conf` 写入 [`ssl_reject_handshake`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_reject_handshake) 规则。IPv4 TCP 443 上没有 SNI 或未匹配站点域名的连接会在握手阶段被拒绝。默认站点仍可接收 HTTP 请求，HTTPS 健康检查需发送匹配站点的 SNI。自定义站点配置不要再声明 `listen 443 ssl default_server;`。升级保留原配置，站点的 Lua WAF 仍需在全局和站点设置中开启。

面板不提供 PHP、MySQL、FTP 或 WordPress 一键部署，邮件功能仅用于 SMTP 通知。
