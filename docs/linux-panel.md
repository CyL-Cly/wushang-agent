# 无伤 Linux 服务器管理面板使用指南

[安装与首次登录](../README.md#无伤-linux-服务器管理面板) · [DNS 自动化](dns-automation.md) · [安全说明](../SECURITY.md)

## 部署第一个网站

1. 在「网站 → Web 服务器」检查当前服务。没有可用服务时，选择 Nginx 或 OpenResty 安装，到「后台任务」查看编译进度和日志。
2. 在「网站 → 全部网站」创建静态站点或反向代理站点，核对域名、网站目录或上游地址。确认域名已解析到目标主机。
3. 在「SSL 证书」申请证书或导入已有证书，部署到对应站点。验证域名与 HTTPS 访问正常后，再开启强制 HTTPS。

## 接管宝塔站点

在「网站 → 全部网站」找到带「宝塔」标记的站点。先备份网站文件和相关数据库，选择一个站点点击「接管」。无伤会备份配置和站点记录，接管成功后从宝塔移除对应站点记录及域名绑定，改由无伤管理并重载 Web 服务器。

**「接管全部」包含筛选条件之外的宝塔站点。** 批量操作时保持页面打开，逐站检查结果。失败时程序会尝试还原该站点。若提示自动还原不完整，请先按提示检查备份目录中的 `nginx.conf`、`site.conf` 和 `restore.sql`，核对配置、域名和访问状态后再继续。

## 添加软件源

在「软件商店 → 商店源」添加可信的 JSON 地址，保存后点击「同步商店」。如果用自己的[无伤监控面板托管应用商店](https://github.com/CyL-Cly/wushang-panel/blob/master/docs/usage.md#托管应用商店)，地址为 `https://你的监控域名/app-store/apps.json`。同步失败时页面可能展示缓存数据，安装前请核对来源和版本。

## 维护与故障恢复

下表适用于以 root 安装的默认实例。自行指定数据目录时，管理命令也要附加相同的 `--data-dir` 参数。

| 需要做什么 | 命令与影响 |
| --- | --- |
| 查找登录地址 | `wushang-agent info` 显示完整地址、安全入口、账号、数据目录和主密钥路径 |
| 检查运行状态 | `wushang-agent health` 检查面板服务，`wushang-agent doctor` 检查环境 |
| 查看服务日志 | `journalctl -u wushang-agent.service` |
| 忘记密码 | `wushang-agent reset-password` 重置主管理员密码，所有会话失效 |
| 更换安全入口 | `wushang-agent reset-entry` 生成新地址，旧地址和所有会话失效 |
| 网络访问被锁定 | 先从防火墙限制来源，再执行 `wushang-agent reset-network` 和 `systemctl restart wushang-agent`。该操作恢复监听 `0.0.0.0`，清除域名、授权 IP 和可信代理限制，恢复访问后需重新配置 |

升级前备份面板数据和站点资料。默认 root 实例的主密钥在 `/etc/wushang/master.key`，位于面板数据目录之外，请单独妥善备份。已有面板服务保持运行，在新版完整包目录执行 `sh install.sh upgrade`，完成后检查健康状态和网站访问。

## 功能索引

| 模块 | 常用操作 |
| --- | --- |
| 网站 | 管理域名、重写规则、反向代理和自定义配置，查看访问统计、访问日志与错误日志 |
| Web 服务器 | 编译安装 OpenResty 或 Nginx，选择版本和模块，切换默认服务并迁移站点配置 |
| 域名与 SSL 证书 | 管理解析记录，通过 acme.sh DNS-01 申请同时覆盖主域名和泛域名的证书，配置续期并部署到站点 |
| WAF | 在 OpenResty 上配置站点规则、自定义正则、CC 限流和 IP 黑白名单，查看拦截日志 |
| 文件与终端 | 编辑、上传、下载、搜索、压缩和恢复文件，打开 WebSocket 终端 |
| 监控 | 查看 CPU、内存、磁盘、网络和 I/O 历史曲线，检查进程与 TCP 连接 |
| 软件与服务 | 管理 Node.js 多版本、Node 项目、Redis、系统服务和 Docker 容器、镜像、网络、卷及 Compose 项目 |
| 安全 | 检查登录记录，管理 UFW、SSH 配置和 Fail2ban 封禁 |
| 计划任务与后台任务 | 管理 `/etc/cron.d/wushang-panel` 中的任务，跟踪编译、签发、同步等任务进度与日志 |
| 面板管理 | 设置管理员和只读账号、SMTP 通知，执行备份与恢复。恢复后面板自动重启 |

编译 Web 服务器时可选择 stream、http_v2、Brotli、VTS、缓存清理、静态资源合并和 RTMP 等模块。OpenResty 已内置 echo、headers-more 和 set-misc，只有 Nginx 提供这些选项。「添加模块」接受服务器上的源码目录绝对路径或可信的 `.tar.gz`、`.tgz`、`.zip` 地址，构建时会追加 `--add-module`。

面板不提供 PHP、MySQL、FTP 或 WordPress 一键部署，邮件功能仅用于 SMTP 通知。
