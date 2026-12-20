# 无伤 Linux 服务器管理面板开发计划与进度

> 本文件是开发进度的主索引。阶段与功能项使用复选框维护，完成后立即勾选并在 `HANDOFF.md` 记录验证结果。

> 下文保留开发阶段的分支、计划和验证记录。当前安装方式见[项目首页](README.md)，日常操作见[无伤面板使用指南](docs/linux-panel.md)。

## 一、约定

- 项目目录：`E:\code\multi-platform\wushang\agent`
- 分支：`feat/server-panel`
- 开发前检查点：`checkpoint/pre-server-panel-dev`（指向 `660a2bb`）
- 计划基准提交 `012ad38` 与 `660a2bb` 仅相差 `src/panel/api_dns.cpp`，开发以 `660a2bb` 为起点。
- Linux 编译和测试使用 [CNB 云开发机](https://cnb.cool/runner_action/wushang-agent)。在 Windows PowerShell 运行 `& 'E:\code\Go\wmymachine\cnbws.exe' -repo runner_action/wushang-agent` 获取 SSH 命令。**测试机每日重置**，未开机时可用 CNB 凭证调用 API 手动启动。见 [HANDOFF.md 第 2 节](HANDOFF.md#2-环境与构建)。
- 多发行版构建验证使用 Docker 容器，先检查当天测试机的 Docker 环境。
- 界面语言：简体中文；单二进制内嵌前端；默认 HTTPS + 随机安全入口
- 明确排除：PHP、数据库、FTP、WordPress、Apache/Caddy/OpenLiteSpeed、邮件服务器、多服务器集中管理、宝塔迁移、商业授权、Git 自动部署、双因素认证

## 二、阶段进度

### P0 代码审查、编译修复、测试基线

- [x] 检查 Git 状态，工作区干净，保留其他改动
- [x] 创建开发前检查点标签 `checkpoint/pre-server-panel-dev`
- [x] 审查现有 `src/panel` 全部源码与 `panel-web`
- [x] 确认 15 项已知问题在源码中的具体位置
- [x] Linux（Ubuntu 24.04）Release 构建通过
- [x] 现有单元测试 `ctest` 通过
- [x] 面板进程启动与 HTTP 响应冒烟测试通过
- [x] 建立面板自动化测试基线（单元 `tests/panel.cpp` + 接口 `tests/panel_smoke.sh`，浏览器测试待 P2 前端就绪）

### P1 默认监听、独立初始化、随机入口、权限修复

- [x] 移除 `panel` 子命令，直接运行即启动面板
- [x] 独立初始化，不依赖监控服务器配置与配对
- [x] 首次运行生成管理员、20 位以上随机密码（24 位）、128 位随机安全入口
- [x] 生成本地自签名 HTTPS 证书并默认启用
- [x] 命令行管理：`info` / `reset-password` / `reset-entry` / `reset-network` / `doctor` / `setup` / `version` / `check-update`
- [x] 安全入口统一校验（页面、资源、API、WebSocket、下载）
- [x] 错误入口返回无面板特征的 404
- [x] 入口重置后旧地址立即失效，日志隐藏入口值
- [x] Argon2id 密码存储，兼容 PBKDF2 并逐步升级
- [x] 登录失败限速、临时封禁与解封
- [x] 会话过期、空闲超时、主动注销、在线会话与强制下线
- [x] 修改密码撤销其他会话
- [x] Cookie HttpOnly / Secure / SameSite
- [x] WebSocket 与 HTTP 共用权限校验（含只读账号限制）
- [x] 修复密码取模越界、`std::rand()` 回退等安全缺陷
- [x] 绑定域名、授权 IP（含 CIDR/IPv6）、可信反向代理的网络访问控制；锁定后可用 `reset-network` 恢复
- [x] 旧前端适配安全入口前缀（相对资源 + `apiUrl()` 前缀，临时兼容，P2 全面重写）

### P2 Vue 3 前端基础架构、登录、首页、布局

- [x] Vite + Vue 3 + TypeScript 工程骨架
- [x] Naive UI、Pinia、Vue Router、ECharts 接入
- [x] 登录页、首页、整体布局（可折叠菜单、顶部信息、任务中心、告警、用户菜单）
- [x] 三种主题（明亮 / 深色 / 跟随系统）
- [x] 全局搜索 `Ctrl+K`
- [x] 按需加载 xterm.js 与 Monaco Editor
- [x] 资源适配随机入口前缀，无外部 CDN
- [x] 前端产物内嵌 C++ 二进制（`cmake/embed_web.cmake`，当前内嵌 212 个资源文件）
- [x] 全模块页面：DNS（账号/域名/解析/DDNS/解析监控/故障切换）、证书中心、网站、Web 服务器、文件、Docker、监控、安全、WAF、日志、终端、计划任务、备份恢复、软件商店、系统服务、账号管理、后台任务、设置
- [x] 本地 `npm run build`（vue-tsc 严格模式 + vite）通过，cnb 编译内嵌成功，单元测试 67 通过 2 跳过，冒烟 92/92 通过
- [ ] 浏览器自动化回归（登录、建站、DNS 账号、证书签发、文件、终端、Docker、软件安装、备份恢复、设置、深色模式、移动端布局）

### P3 数据库迁移、凭据加密、持久化任务

- [x] 版本化迁移机制 `schema_migrations`（当前 `schemaVersion()` = 9，幂等 `addColumnIfMissing`）
- [ ] 逻辑数据表补全（已完成认证、审计、DNS、SSL、任务 13 张表；网站、项目、软件、监控、安全、备份、通知等表随对应阶段补充）
- [x] AES-256-GCM 加密能力与独立主密钥文件（仅 root 可读）已就绪
- [x] 敏感信息脱敏（设置接口 `isSensitiveSetting`、日志 `redactSecrets`、任务日志）
- [x] DNS 账号凭据改用加密列 `credentials_enc` 存储（绑定账号 id，读取时自动迁移旧明文，接口只返回脱敏值）
- [x] 凭据轮换接口 `POST /api/dns/accounts/:id`；删除账号前检查证书依赖
- [x] 持久化后台任务系统（8 种状态、进度、实时日志、取消、重试、暂停/继续、依赖、互斥锁）
- [x] 重启后恢复任务（已注册且可恢复的任务重新排队，其余标记为已中断）

### P4 四家 DNS API、账号及域名同步

- [x] 统一 `DnsProvider` 接口（`src/panel/dns/provider.{hpp,cpp}`，HTTP 可注入以便测试）
- [x] Cloudflare 完整分页（List Zones，`result_info.total_pages`）
- [x] 阿里云完整分页（DescribeDomains，`TotalCount` + 页大小双重终止）
- [x] 腾讯云 API 3.0 完整分页（DescribeDomainList，TC3-HMAC-SHA256 签名）
- [x] 华为云完整分页（ListPublicZones，SDK-HMAC-SHA256 签名）
- [x] 保留旧版 DNSPod 与 GoDaddy 兼容服务商（同样改为完整分页）
- [x] 凭据验证、错误码中文提示、权限不足识别、限流标记（`Result.permission` / `rateLimited`）
- [x] 解析记录增删改查与 DNS-01 验证记录（仅操作本次任务自己的 TXT 值）
- [x] 域名同步：保存账号后立即同步、每 6 小时自动同步、`POST /api/dns/accounts/:id/sync` 立即同步
- [x] 域名归属冲突识别（多账号重复域名按权威 NS 判定，无法判定时标记 `conflict`）
- [x] 域名落库 `dns_zones`（含 NS、记录数、失联标记；失联只标记不删除）
- [x] `GET /api/dns/zones`、`POST /api/dns/zones/:id`（单域名自动签发开关）
- [ ] 四家真实凭据联调（待用户提供授权测试账号与域名）

### P5 SSL 自动签发、自动部署及续期

- [x] 每个托管域名独立签发 `主域名 + 泛域名` 证书（`planAutoIssue` 只处理 `lost=0 / authoritative=1 / auto_issue=1` 的域名，覆盖不完整或进入续期窗口才建任务）
- [x] acme.sh 版本固定与校验（设置键 `acme_version`，默认 `3.1.0`）、独立工作目录、生产 `/www/server/wushang/acme` 与测试 `/www/server/wushang/acme-staging` 隔离
- [x] 统一 DNS 适配器完成 DNS-01 验证记录操作（`dns/catalog` 提供凭据映射、acme.sh 环境变量与插件映射）
- [x] 已有有效证书跳过重复申请（正常路径不再使用 `--force`，仅操作员显式要求时使用）
- [x] 并发去重（任务锁 `cert:<domain>`）、最多两个并行任务（`setKindConcurrencyLimit("ssl-issue", 2)`，排队任务保持“等待中”）、失败继续下一个
- [x] 重启后恢复未完成签发任务（先监听成功再 `recoverTasks()`；`resetInterruptedCerts()` 清理无活动任务的 `issuing` 证书）
- [x] 精确部署匹配（站点全部域名必须被覆盖，`a.b.example.com` 不匹配；`cert_locked` 站点跳过）
- [x] 版本化证书目录 `<certs>/dns/<domain>/v<timestamp>/`、`current` 原子切换、配置测试后重载、失败回滚
- [x] 部署后校验实际提供的证书指纹
- [x] 自动续期调度（优先 CA 推荐续期时间，否则剩余生命周期三分之一）+ systemd timer 兜底（`renew.request`）+ 共用任务锁
- [x] 到期 14/7/3/1 天告警（`dueAlertThreshold`，按阈值首次进入窗口触发，签发成功后重置）
- [x] 手动上传 PEM 证书、下载、版本列表、回滚、批量续期/部署、按状态与关键字筛选
- [x] 面板自身证书独立绑定（`POST /api/certificates/:id/panel`），绑定后纳入自动续期部署
- [x] 证书中心接口字段齐全（主域名/SAN、服务商与账号、CA、算法、签发与到期时间、剩余天数、自动续期开关、已部署站点、上次续期结果、失败原因）
- [ ] 四家真实凭据 + 授权测试域名下的真实签发、泛域名同名 TXT 共存、续期闭环与站点实际 HTTPS 验收（受外部条件限制，待用户提供凭据）
- [x] Web 服务器已安装环境下的真实站点部署验收（P7a 期间在 cnb 用手动上传证书补验：站点 HTTPS 返回 200，`openssl s_client` 实际指纹与证书中心一致；ACME 自动签发后的真实部署仍受真实凭据限制）
- [x] 证书中心前端界面（`panel-web/src/views/ssl/CertificatesView.vue`：列表、筛选、批量申请/续期/部署、上传、版本与回滚、面板证书绑定）

### P6 DNS 解析、批量操作、DDNS、故障切换

- [x] 记录 CRUD（A/AAAA/CNAME/MX/TXT/NS/SRV/CAA）、搜索筛选、复制（`src/panel/dns/records.{hpp,cpp}`、`src/panel/api_dns.cpp`）
- [x] 批量添加、修改、删除、替换服务器 IP（`/api/dns/records/batch`、`/api/dns/records/replace-ip`）
- [x] TTL、优先级、线路、权重、Cloudflare 代理状态（服务商不支持字段通过 `unsupported_fields` 明确返回）
- [x] 导入导出、变更历史、修改前预览（`dry_run`）、解析检测与冲突检测
- [x] 网站创建联动创建解析记录（`create_dns` + `dns_ip`）
- [x] DDNS（IPv4/IPv6、网卡、公网 IP 检测、多域名多记录、周期、验证、历史、失败告警日志；`src/panel/dns/automation.cpp`）
- [x] 健康检查（HTTP/HTTPS/TCP、直连目标 IP 并保留 Host 与 SNI、间隔、超时、状态码与内容匹配）
- [x] 故障切换（主备、自动/手动切换、自动回切、冷却时间、历史与告警日志）
- [x] 同一条记录不能同时被 DDNS 与故障切换控制
- [x] 单机离线限制说明（接口 `note` 字段与 `docs/dns-automation.md`）
- [x] DNS 页面前端界面（`panel-web/src/views/dns/`：账号、域名列表、解析记录、DDNS、解析监控、故障切换）
- [ ] 四家真实凭据下的实机联调（受外部条件限制，待用户提供授权测试账号与域名）

### P7 Nginx、OpenResty 及网站管理

- [x] 在线版本列表、指定安装、版本切换、升级、卸载、回滚（`src/panel/webserver/manager.*` + `src/panel/api_webserver.cpp`；staging 编译、DESTDIR 安装、激活失败自动回滚）
- [x] 启停、平滑重载、开机启动、编译参数、模块管理、运行状态（`/api/webserver/status|modules|autostart`，`/api/webserver/action` 支持按 id 指定服务器）
- [x] 主配置与站点配置分离、语法检查、配置历史与恢复（`/api/webserver/config/test|history|revision|restore`、`/api/sites/:id/config/history|revision|restore`，默认保留 20 个版本）
- [x] 站点模型拆分与迁移 v12（`src/panel/sites/`：模型/渲染/代理规则/设置项/WAF；`site_domains`、`proxy_rules`、`site_versions` 表；`/api/sites/:id/settings|proxy-rules|versions`；旧 `/api/sites*` 字段兼容）
- [ ] 网站类型：静态、反向代理、Node.js、Python、Java、Go、.NET、其他项目
- [ ] 站点设置全集（多域名多端口、默认站点、目录、首页、错误页、缓存、Gzip/Brotli、重定向、伪静态、目录限制、Basic Auth、防盗链、IP 黑白名单、限速、自定义响应头、HTTPS 跳转、HTTP/2 与 HTTP/3、到期停用、日志、统计、备份、导入导出、DNS 联动、SSL 自动匹配、WAF 开关）
  - [x] 后端渲染接入（`c8fda29`）：默认站点、运行目录、首页、目录浏览、禁止路径、错误页、静态缓存、Gzip/Brotli、重定向、伪静态、防盗链、IP 黑白名单、限速与带宽、自定义响应头、HTTP/2 与 HTTP/3（按 `nginx -V` 能力检测输出）、日志开关、到期停用、Basic Auth（`{SHA}`/htpasswd 哈希存储，接口脱敏）；单测 `PanelSites.*` 11 项、冒烟 128/128、cnb 实机 73 项行为断言全过
  - [ ] 未做：HTTPS 强制跳转渲染、到期停用定时扫描（P14）、统计、备份、导入导出、DNS 联动、SSL 自动匹配、WAF 开关、站点设置前端页面
- [ ] 反向代理高级能力（多路径多目标、WebSocket/SSE、请求头、Host 与真实 IP、上游证书校验与 SNI、超时、请求体、缓存、内容替换、负载均衡、权重、连接限制、失败重试、日志、预览与回滚）

### P8 多语言项目运行管理

- [ ] Node.js / Python / Java / Go / .NET 运行环境安装与切换
- [ ] 项目创建、修改、删除、工作目录、启动命令与参数、环境变量
- [ ] 独立低权限运行用户、独立 systemd 单元与日志
- [ ] 端口检测、依赖安装、启停重启、开机启动、异常自动重启
- [ ] CPU/内存用量、实时日志、日志清理、关联反向代理与域名、SSL 自动部署

### P9 文件管理、编辑器、终端

- [ ] 目录树、面包屑、多标签、列表与网格、搜索（文件名与内容）
- [ ] 创建、复制、剪切、粘贴、移动、重命名、批量操作、收藏夹、最近访问
- [ ] 权限、所有者、递归权限、软链接、属性、校验值、目录空间统计、隐藏文件
- [ ] 回收站、恢复、清空、自动清理
- [ ] ZIP/TAR/GZ/XZ/7Z 压缩解压
- [ ] 拖拽上传、分片上传、断点续传、多文件上传下载、大文件流式传输、远程 URL 下载
- [ ] 图片/视频/音频/文本预览、文件差异对比
- [ ] Monaco Editor（语法高亮、行号、搜索替换、多标签、编码识别、草稿、版本备份、冲突检测、保存前检查）
- [ ] 路径穿越、符号链接、压缩包越界、覆盖冲突、敏感目录权限防护
- [ ] xterm.js 终端（ANSI、PTY 自适应、中文 UTF-8、交互程序、复制粘贴、多标签、全屏、字体主题字号、命令收藏、目录跳转、心跳与断线提示、会话失效关闭、管理员专用、连接事件记录）

### P10 Docker、软件商店、Redis

- [ ] Docker 概览、容器 CRUD 与详情、容器终端与日志
- [ ] 镜像搜索/拉取/删除/导入/导出/标签
- [ ] 网络、数据卷、Compose 在线编辑与部署、镜像仓库与凭据、镜像源、应用模板、清理
- [ ] 容器端口一键关联反向代理、域名与 SSL
- [ ] 受控软件目录（移除任意包名安装接口），安装、升级、卸载、依赖检查、安装日志、服务状态、配置入口、开机启动、失败回滚、更新提醒
- [ ] Redis 安装、启停、配置、内存与淘汰、RDB/AOF、统计、慢日志、备份恢复、默认仅本地访问与外网风险提示

### P11 防火墙、SSH、Fail2Ban、WAF、安全审计

- [ ] 安全概览与一键安全检查、修复建议
- [ ] UFW 防火墙（启停、入站出站、TCP/UDP、IPv4/IPv6、端口范围、IP/CIDR、允许/拒绝/限制、批量导入导出、备注、监听端口与占用进程、防火墙日志、风险检查、管理端口保护、定时自动回滚）
- [ ] SSH 管理（端口、密码登录、root 策略、公钥、状态、当前登录、登录历史、异常告警、配置检查后重载、新端口验证前保留原访问）
- [ ] Fail2Ban（安装、服务、SSH 与 Web 防爆破、Jail、封禁时间、失败次数、检测窗口、白名单、已封禁列表、手动封禁解封、日志）
- [ ] WAF（全局与站点开关、观察与拦截模式、黑白名单、UA 策略、CC 限制、请求检查、恶意请求规则、敏感路径、拦截页、临时封禁、自定义规则、规则启停与版本、统计、拦截日志与误报放行）
- [ ] 仅在具备能力的运行环境显示高级 WAF 已生效
- [ ] 操作审计（登录、配置、文件、软件、服务、DNS、证书）

### P12 防篡改、异常检测、安全基线

- [ ] 文件 SHA-256 基线、inotify 监控、定期全量核对、排除目录
- [ ] 维护模式、变更历史、告警模式、可选自动恢复、恢复前保留异常副本
- [ ] 安全基线检查（SSH 配置、危险权限、可疑用户、异常登录、异常监听端口、计划任务变化、系统服务变化、关键配置变更、面板安全设置、SSL 到期风险）

### P13 首页、监控、日志、告警

- [ ] 首页信息与快捷操作补全
- [ ] 监控模块（CPU、内存、负载、网络、磁盘、进程、网站、Docker）与时间范围、聚合、保留周期、CSV 导出、阈值告警
- [ ] 日志中心（13 类日志、实时追踪、搜索、时间筛选、分页、下载、清理、轮转、保留周期）
- [ ] 告警通知（站内、SMTP、Webhook）与事件清单、去重、静默、恢复通知、测试发送

### P14 计划任务、备份、对象存储、恢复

- [ ] 任务类型（Shell、URL、网站备份、面板备份、目录备份、Redis 备份、数据卷备份、日志切割、清理、可用性检查、健康检查、SSL 续期检查、DNS 同步）
- [ ] 调度（Cron 表达式、手动执行、暂停恢复、超时、失败重试、防重复、执行历史、通知）
- [ ] 备份内容（面板配置与数据库、网站文件、Web 配置、证书、项目配置、Redis、Compose 与数据卷、指定目录、灾难恢复包）
- [ ] 备份目标（本地、S3、OSS、COS、OBS、R2）
- [ ] 压缩加密、保留策略、SHA-256 校验、下载、恢复预览、恢复前备份、单项目与完整恢复、失败回滚
- [ ] SQLite 一致性备份与恢复（安全关闭连接、处理 WAL、重启后校验）

### P15 设置、账号、服务、界面完善

- [ ] 面板设置全集（名称、域名、监听、IPv6、入口、证书、授权 IP、可信反代、密码策略、登录限制、会话超时、未授权响应、首页、菜单、主题、默认目录、服务器 IP、时区、时间同步、自动备份、自动更新、数据与日志保留、面板服务启停）
- [ ] 系统服务（systemd 列表、搜索筛选、启停重启重载、开机自启、详情、日志、配置、失败诊断）
- [ ] 账号管理（管理员与只读、增删禁用、改密、登录历史、撤销会话）
- [ ] 只读权限后端强制，覆盖下载、WebSocket、配置读取、日志、备份等全部敏感接口

### P16 安装升级、系统兼容、完整回归

- [ ] 默认目录结构落地
- [ ] `sudo bash install.sh` 独立初始化（不安装可选软件）
- [ ] systemd 面板服务（新装面板与监控专用服务区分，放宽文件系统限制）
- [ ] 升级流程（备份、验签、健康检查、失败自动回滚）
- [ ] 卸载保留数据，完整清理独立操作
- [ ] Debian 12 / 13、Ubuntu 22.04 / 24.04 / 26.04 全新环境验收
- [ ] Windows 与 OpenWrt 原有 Agent 回归
- [ ] 构建条件统一，防止跨平台链接错误

### P17 文档、发布包、功能对照复核

- [ ] 使用文档、安装文档、恢复文档
- [ ] 测试报告（区分已实现、已测试、已实机验证、受外部条件限制）
- [ ] 功能对照复核（aaPanel 日常运维基线）
- [ ] 发布包与签名

## 三、已知问题修复清单

| # | 问题 | 状态 |
|---|---|---|
| 1 | 初始密码取模值与字符集长度不匹配，越界 | 已修复（P1，`crypto::randomFromAlphabet` 拒绝采样） |
| 2 | 随机数失败回退 `std::rand()` | 已修复（P1，`RAND_bytes` 失败即抛异常） |
| 3 | DNS 密钥明文存储 | 已修复（P3，`credentials_enc` + `crypto::seal`，读取时自动迁移） |
| 4 | 设置接口敏感信息过滤不完整 | 已修复（P1，`isSensitiveSetting` + `*_set` 标记） |
| 5 | WebSocket 终端未完整执行角色限制 | 已修复（P1，`auth::guard` + 管理员复核 + 审计） |
| 6 | Cloudflare / 阿里云 / 旧版 DNSPod 只读第一页 | 已修复（P4，统一 `DnsProvider` 完整分页） |
| 7 | 腾讯云 API 3.0 与华为云未实现域名列举 | 已修复（P4，TC3 / SDK-HMAC-SHA256 签名 + 分页） |
| 8 | 添加账号后未自动创建证书任务 | 已修复（P5，同步后 `planAutoIssue` 为每个域名创建独立 `ssl-issue` 任务） |
| 9 | 证书自动匹配过宽，存在错误部署风险 | 已修复（P5，站点全部绑定域名必须被覆盖，单标签通配符，`cert_locked` 跳过） |
| 10 | 站点证书文件复制，续期后无同步部署机制 | 已修复（P5，版本化目录 + staging + 配置测试 + 重载 + 失败回滚 + 实际指纹校验） |
| 11 | 申请流程使用 `--force` | 已修复（P5，正常自动路径不再 `--force`，有效且覆盖完整的证书直接跳过） |
| 12 | 任务仅在进程内运行，重启后无法恢复 | 已修复（P3，`src/panel/tasks` 持久化任务系统） |
| 13 | 安装与更新脚本依赖监控配置和配对凭据 | 待修复（P16） |
| 14 | systemd 文件系统保护策略与服务器管理冲突 | 待修复（P16） |
| 15 | OpenWrt 构建条件与面板入口条件不统一 | 已修复（P1，统一 `WUSHANG_PANEL` 宏） |

## 四、测试矩阵

- 系统兼容：Debian 12 / 13，Ubuntu 22.04 / 24.04 / 26.04
- DNS 与证书专项：见计划第十七章 17.2
- 安全与可靠性：见计划第十七章 17.3
- 浏览器自动化：见计划第十七章 17.4

## 五、进度日志

| 日期 | 内容 |
|---|---|
| 2026-12-18 | P0 启动：建立检查点、审查源码、Linux 构建与单元测试基线通过 |
| 2026-12-18 | P1 完成：默认监听、独立初始化、128 位安全入口、Argon2id、会话与限速、网络访问控制、CLI；`ctest` 通过，`panel_smoke.sh` 36/36 通过 |
| 2026-12-18 | 旧前端临时适配安全入口前缀（相对资源引用 + `apiUrl()`），已验证入口下页面与静态资源可加载 |
| 2026-12-18 | P3 完成：DNS 凭据加密存储与轮换、持久化后台任务系统（8 状态、互斥锁、重启恢复、日志脱敏）；迁移升至 v7；`ctest` 通过，`panel_smoke.sh` 43/43 通过 |
| 2026-12-18 | P4 完成：统一 `DnsProvider` 层（四家 + 旧版 DNSPod / GoDaddy 完整分页、签名、权限与限流识别、解析记录与 DNS-01 验证记录）、域名同步（首次/6 小时/立即）、多账号归属冲突判定、`dns_zones` 落库；迁移升至 v8；新增 9 项 DNS 单元测试，`ctest` 通过，`panel_smoke.sh` 43/43 通过；四家真实凭据联调待用户提供 |
| 2026-12-18 | P5 完成（后端）：`dns/catalog` + `ssl/cert` + `ssl/issue`；每个域名独立 `主域名 + 泛域名` 签发任务、acme.sh 固定版本与生产/测试隔离、有效证书跳过、任务锁与最多两个并行任务、重启恢复与中断证书修复、版本化目录与原子切换、精确部署匹配 + staging/配置测试/重载/回滚/实际指纹校验、自动续期 + systemd timer 兜底、14/7/3/1 告警、手动上传/下载/版本/回滚/批量操作、面板自身证书绑定；迁移升至 v9；新增 8 项 SSL 单元测试与任务限流测试，`ctest` 通过（单元 61 项中 59 通过、2 跳过），`panel_smoke.sh` 60/60 通过；实机验证覆盖手动上传、版本回滚、部署匹配规则、失败记录、acme.sh 3.1.0 自动安装、崩溃后任务恢复、面板证书绑定后实际提供的新指纹；真实 DNS 凭据与成功签发、真实站点部署仍待外部条件 |
| 2026-12-18 | 检查点 `checkpoint/before-p6-continue`：接收并提交工作区已有并行改动（DNS 记录 WIP、面板安装/升级脚本、`health` 命令、`panel-web` 脚手架） |
| 2026-12-18 | cnb 编译机（Debian 13，20 核 40G）安装构建依赖并跑通基线：Release 构建通过、`ctest` 通过、`panel_smoke.sh` 60/60；修复 Debian 13 / g++14 下 `api_terminal.cpp` 缺少 `<algorithm>` 的编译错误 |
| 2026-12-18 | P6 完成（后端）：接入 DNS 解析记录模块（`dns/records`、`api_dns.cpp` 路由 + `create_dns` 建站联动、迁移 v10 `dns_record_history`）；新增 `dns/automation`（DDNS 公网/网卡地址检测、周期更新、解析验证、历史与失败告警日志；直连目标 IP 的健康检查含 Host/SNI；主备故障切换、冷却、回切、手动切换、手动模式、DDNS 与故障切换互斥）；`api_dns_auto.cpp` 提供 `/api/dns/records/*`、`/api/dns/ddns/*`、`/api/dns/health`、`/api/dns/failover/*`；迁移升至 v11（`ddns_rules`、`ddns_history`、`failover_rules`、`failover_history`、`health_checks`）；新增 8 项 DNS 单元测试（记录校验/冲突、CRUD/替换/历史、状态码匹配、地址检测、DDNS 变化才提交、故障切换/回切、冷却/手动/互斥、本地真实 HTTP/TCP 探测）；`unit` 69 项中 67 通过、2 跳过（原有跳过），`panel_smoke.sh` 80/80 通过；`docs/dns-automation.md` 说明接口与单机离线限制；四家真实凭据实机联调与 DNS 页面（P2 前端）仍待后续 |
