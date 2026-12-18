# HANDOFF

> 交接文档：记录当前进度、已验证功能、未完成项目、测试结果与下一个阶段。每次阶段完成后更新。

## 1. 当前位置

- 分支：`feat/server-panel`
- 起点：`660a2bb`（`feat(panel): server panel subcommand with sites, files, security, docker, terminal and web UI`）
- 检查点标签：`checkpoint/pre-server-panel-dev`
- 当前阶段：**P4 完成，下一步 P5 SSL 自动签发 / 部署 / 续期**（随后 P2 前端重构）
- 注意：同一工作区还有另一路并行改动（安装/升级脚本、`health` 命令、WebSocket 来源校验、工具目录限制、`panel-web` 前端脚手架等），本次提交只纳入 P4 相关文件，其余保持未提交状态。


## 2. 环境与构建

| 用途 | 主机 | 说明 |
|---|---|---|
| 开发 | 本地 Windows | `E:\code\multi-platform\wushang\agent` |
| 编译/测试 | `ssh hs`（Ubuntu 24.04） | 源码同步到 `/root/ws-src`，构建目录 `/root/ws-src/build/linux` |
| 多发行版验证 | `ssh cnb-e7d-…@cnb.space` | 无本地工具链，用 Docker 容器构建 |

**2026-12-18 更新：`hs` 已被重置**（主机名 `huoshangz`，SSH 主机指纹已变更，本地 `known_hosts` 中该主机旧记录已替换）。
重置后需要重新安装构建依赖（已执行）：

```bash
apt-get install -y build-essential cmake ninja-build pkg-config protobuf-compiler \
  libprotobuf-dev libwebsockets-dev libtomlplusplus-dev libcurl4-openssl-dev \
  libssl-dev libsqlite3-dev libcap-dev libsystemd-dev libgtest-dev zlib1g-dev \
  libargon2-dev zip unzip tar curl wget ca-certificates git sqlite3
```

重置后 8888 端口已无用户实例，测试仍统一使用独立 `--data-dir` 与端口 18999/18998。


同步与构建命令（在本地 Windows 执行）：

```powershell
tar -cf - --exclude=.git --exclude=./build --exclude=./dist --exclude=./vcpkg_installed `
  --exclude=./nezha-agent-linux --exclude=./宝塔面板页面 -C E:\code\multi-platform\wushang\agent . `
  | ssh hs "mkdir -p /root/ws-src && tar -xf - -C /root/ws-src"
```

```bash
ssh hs
cd /root/ws-src
cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build/linux -j"$(nproc)"
ctest --test-dir build/linux --output-on-failure
```

## 3. 已验证

| 项目 | 结果 | 验证方式 |
|---|---|---|
| Linux Release 构建 | 通过 | hs（Ubuntu 24.04，g++ 13.3，cmake 3.28） |
| 面板单元测试 | 通过 | `ctest --test-dir build/linux`，51 通过 / 2 跳过（`tests/panel.cpp`，含 9 项 `PanelDns.*`） |
| 面板接口冒烟测试 | 通过 43/43 | `bash tests/panel_smoke.sh ./build/linux/wushang-agent` |
| 默认启动面板 | 通过 | 直接运行即监听，无 `panel` 子命令（退出码 2） |
| 随机安全入口 | 通过 | 入口前缀下页面/资源/API/WebSocket 可用，错误入口返回无特征 404 |
| 登录、限速、封禁、解封 | 通过 | 冒烟测试 4 + 1 项 |
| 会话（过期、空闲、下线、撤销） | 通过 | 冒烟测试 4 项 |
| 只读账号后端强制 | 通过 | 冒烟测试 4 项（含 WebSocket 拒绝） |
| CLI（`info` / `reset-entry` / `reset-network` / `doctor` 等） | 通过 | 冒烟测试 CLI 段，含锁定后 `reset-network` 恢复 |
| 自签名 HTTPS | 通过 | `selfcert::generate`，ECDSA P-256 + 主机名/IP SAN |
| 旧前端入口兼容 | 通过 | `https://127.0.0.1:18998/<entry>/` 返回相对资源引用，`app.js` / `style.css` 均 200 |
| DNS 凭据加密 | 通过 | 单元测试覆盖 `crypto::seal`；账号接口只返回脱敏值 |
| 持久化任务 | 通过 | 单元测试覆盖落库、互斥锁、失败释放锁、重启恢复（已注册/未注册）、重试限制 |
| 四家 DNS 域名分页与签名 | 通过（模拟 API） | 单元测试：Cloudflare 3 页 / 阿里云 250 域名 / 腾讯云 TC3 签名 250 域名 / 华为云 SDK-HMAC 503 域名；权限不足识别 |
| DNS-01 验证记录 | 通过（模拟 API） | 单元测试：仅删除本次任务自己的 TXT 值，同名其他记录保留 |
| 域名同步与失联标记 | 通过 | 单元测试：新增/更新/失联、幂等重跑、`dns_zones` 落库 |
| 新增 DNS 接口实机 | 通过 | hs 上启动面板实测：`/api/dns/providers`（腾讯云、华为云 `can_list=true`）、添加账号后自动创建 `dns-sync` 任务、错误凭据写入 `last_error`、`GET /api/dns/zones` 200、手动同步返回任务 |

冒烟测试使用独立 `--data-dir`（`/tmp/...`）与端口 18999；**hs 已重置，8888 端口当前没有用户实例，但测试仍不得占用默认端口。**

尚未验证：Linux 实机完整功能、四家 DNS 真实凭据联调、证书签发闭环、浏览器自动化。

## 3.1 P1 实现要点

- 新增模块目录：`src/panel/core`（crypto / migrations / audit / selfcert）、`src/panel/auth`（auth）、`src/panel/app`（bootstrap / cli / panel_main）；删除旧 `src/panel/panel_main.cpp`。
- 密码：libargon2 Argon2id；旧 `pbkdf2$iter$salt$hex` 仍可校验并在登录成功后自动升级。CMake 优先静态库 `libargon2.a`，缺失即 FATAL_ERROR（需 `apt install libargon2-dev`）。
- 随机性：`util::randomBytesString` 去掉 `std::rand()` 回退；`crypto::randomFromAlphabet` 拒绝采样。
- 安全入口：settings 键 `panel_entry`（`crypto::randomHex(16)`）；`auth::matchEntry` 统一校验；已删除 `Server: WushangPanel` 响应头。
- 会话：`auth_sessions` 仅存 token 的 SHA-256；Cookie `ws_panel`，`Path=/<entry>/; HttpOnly; SameSite=Strict; Secure`；支持绝对过期、空闲超时、在线会话、强制下线、改密撤销其他会话。
- 登录限速：`login_events` 表，默认 `login_max_fail=5` / `login_window=300` / `login_ban_sec=900`，提供 `/api/access/unban`。
- 网络访问控制：`auth::networkGuard`（`panel_domain`、`panel_allowed_ips` 支持 CIDR 与 IPv6 前缀、`panel_trusted_proxies` 改写 `remote_ip`），不满足返回无特征 404。
- 路由错误处理：`dispatchHttp` 捕获 `ApiError` 并返回其状态码。
- 启动架构：`src/app/main.cpp` 定义 `WUSHANG_PANEL` 时默认进入面板；`run` / `setup` / `pair` / `token-files` 保留为监控专用模式；OpenWrt/Windows 不再引用面板入口。
- 初始化：`openPanelStorage`（目录、主密钥、SQLite、迁移）、`preparePanel`（24 位随机密码、`must_change=1`、入口、`installed_at`）、`ensurePanelTls`；root 默认数据根 `/var/lib/wushang/panel`，主密钥 `/etc/wushang/master.key`（0600，权限不合规即报错）。
- 迁移：`schema_migrations` + `runMigrations()`，v1 baseline、v2 auth-hardening、v3 audit-log、v4 dns-accounts-and-zones、v5 ssl-automation、v6 persistent-tasks、v7 task-state、v8 dns-zone-sync；`schemaVersion()` = 8。

## 3.2 本阶段额外修复

- `redactSecrets` 由 `std::regex` 改为手写扫描（`(?i)` 会导致启动抛异常）。
- `doctor` 端口检查：识别“已被 wushang-agent 占用”为通过、他人占用为失败、缺 `ss` 时跳过。

## 3.3 P3 实现要点

- 新增 `src/panel/tasks`（`tasks.hpp` / `tasks.cpp`），`api.hpp` 只保留引用，旧 `api_common.cpp` 内存任务实现已删除。
- 状态机：`pending` / `running` / `retry_wait` / `paused` / `success` / `failed` / `cancelled` / `interrupted`；JSON 同时保留旧前端使用的数字 `status`。
- 持久化：创建即写入 `tasks`（含 `state`、`progress`、`lock_key`、`payload`、`resumable`、`user`），日志流式写入 `task_logs`，每次执行写一条 `task_runs`。
- 互斥：`TaskOptions::lockKey` 同时在内存与数据库中判断占用；`startTask` 冲突时返回 `nullptr`（软件安装、证书签发均已接入）。
- 恢复：启动时 `recoverTasks()` 重新排队“已注册 + resumable”的任务，其余标记 `interrupted`；DNS 签发任务通过 `registerDnsTaskKinds()` 注册。
- 新增接口：`POST /api/tasks/:id/retry`、`/pause`、`/resume`；任务详情优先回放 `task_logs`。
- DNS 凭据：`accountCred()` 读取 `credentials_enc`（AAD 绑定账号 id），遇到旧明文自动迁移并清空明文列；`storeCred()` 写入；新增 `POST /api/dns/accounts/:id`（轮换）与删除前的证书依赖检查。
- 迁移 v7：`tasks.state` 列 + 索引，旧数字状态回填为状态名。**注意索引必须在列创建之后建立**，否则整个迁移事务回滚。

## 3.4 P4 实现要点

- 新增 `src/panel/dns/`：`provider.{hpp,cpp}`（统一 `DnsProvider`）、`credentials.{hpp,cpp}`（凭据加解密）、`sync.{hpp,cpp}`（域名同步与归属判定）。
- `DnsProvider` 抽象：`testCredentials` / `listZones` / `listRecords` / `createRecord` / `updateRecord` / `deleteRecord` / `addChallengeTxt` / `removeChallengeTxt`；HTTP 通过 `dns::setHttp` 可注入，测试无需真实凭据。
- 四家实现：Cloudflare（`result_info.total_pages`）、阿里云（HMAC-SHA1 RPC 签名 + `TotalCount`/页大小）、腾讯云 API 3.0（TC3-HMAC-SHA256，`DescribeDomainList` / `DescribeRecordList` / `Create|Modify|DeleteRecord`）、华为云（SDK-HMAC-SHA256，`/v2/zones` 与 recordsets）；旧版 DNSPod、GoDaddy 保留并改为完整分页。
- 统一错误语义：`Result.permission`（401/403、Unauthorized/AuthFailure/Forbidden）、`Result.rateLimited`（429、Throttling/RequestLimitExceeded），错误信息为中文且不包含凭据。
- DNS-01：按最长后缀匹配托管域名，验证记录只增删本次任务自己的 TXT 值，同名其他记录保留。
- 同步：保存/轮换账号后立即创建 `dns-sync` 任务（锁 `dns-sync:<id>`，可恢复），`startSyncScheduler()` 每 6 小时全量同步；`POST /api/dns/accounts/:id/sync` 立即同步。
- 归属冲突：同一域名出现在多个账号时用 `dig`/`nslookup` 的权威 NS 与各账号上报 NS 比对，唯一匹配者 `authoritative=1`，其余 `duplicate`；无法判定全部标记 `conflict`（避免重复签发）。
- 失联域名只标记 `lost=1`，不删除行，证书与站点配置保持不变。
- 迁移 v8：`dns_zones.name_servers`、`dns_zones.record_count` 与 `(account_id, lost)` 索引。
- `api_dns.cpp` 删除旧的单页 `providerDomains()` 与本地签名/HTTP 代码，改为调用统一层；新增 `GET /api/dns/zones`、`POST /api/dns/zones/:id`（自动签发开关）；账号删除时连带清理 `dns_zones`。
- 华为云账号字段调整：新增 `access_key` / `secret_key`（用于域名与解析管理），原用户名/密码仅供 acme.sh 插件使用，二者至少填一组。

## 3.5 仍未完成

- 已知问题 #8 / #9 / #10 / #11 / #13 / #14：见 `PLAN.md` 第三节（#3、#12 在 P3 修复，#6、#7 在 P4 修复）。
- 四家 DNS 真实凭据与授权测试域名仍未提供，P4 联调标记为未完成（模拟 API 与错误路径已覆盖）。
- `.cnb.yml` 的 install-deps 已补 `libargon2-dev`；其余 CI/安装脚本工作属于 P16。
- `packaging/install.sh`、`update.sh` 的面板模式改造仍在并行进行中。
- 旧前端 `panel-web` 仅做了安全入口前缀兼容，其余仍为原生 JS 单文件，待 P2 重构。



## 4. 现状盘点（静态审查结论，P1 后更新）

- 后端 `src/panel` 仍有多个大单文件（`api_sites.cpp` 53 KB、`api_software.cpp` 35 KB、`api_dns.cpp` 34 KB），后续按计划第十四章逐步拆分。
- 前端 `panel-web` 仍为单文件 `app.js`（约 139 KB）+ `index.html` + `style.css`，待 P2 全面重构；当前仅做了安全入口前缀兼容。
- 数据库已有版本化迁移（v8）；DNS 凭据已加密存储；域名同步结果落库 `dns_zones`。
- 任务系统已持久化并支持重启恢复。
- 面板已可直接运行启动；安装脚本的独立初始化改造仍在进行（P16）。


## 5. 已知问题（第一批修复）

见 `PLAN.md` 第三节。已定位位置：

| # | 位置 |
|---|---|
| 1 | `src/panel/panel_main.cpp` `randomPassword()`：`alphabet` 实际 56 字符，取模使用 69 |
| 2 | `src/panel/util.cpp` 随机数实现（`std::rand()` 回退） |
| 3 | `src/panel/store.cpp` `dns_accounts.credentials` 明文 |
| 4 | `src/panel/api_core.cpp` 设置读取接口仅过滤邮件密码 |
| 5 | `src/panel/api_terminal.cpp` WebSocket 鉴权 |
| 6 | `src/panel/api_dns.cpp` `providerDomains()` 未分页 | 已修复（P4，`src/panel/dns/provider.cpp`） |
| 7 | `src/panel/api_dns.cpp` `tencentcloud` / `huaweicloud` `canList=false` | 已修复（P4，API 3.0 与华为云签名实现） |
| 8 | `src/panel/api_dns.cpp` `dnsAccountAdd()` |
| 9 | `src/panel/api_dns.cpp` `applyToMatchingSites()` 后缀匹配 |
| 10 | `src/panel/api_sites.cpp` `applySiteCertFiles()` 文件复制 |
| 11 | `src/panel/api_dns.cpp` `buildIssueScript()` `--force` |
| 12 | `src/panel/api_common.cpp` 任务实现 |
| 13 | `packaging/install.sh`、`packaging/update.sh` |
| 14 | `packaging/wushang-agent.service` |
| 15 | `CMakeLists.txt` 面板条件与 `src/app/main.cpp` 入口条件 |

## 6. 下一个阶段

P4 已完成。下一步 **P5 SSL 自动签发 / 部署 / 续期**；P2 前端重构排在核心链路之后，避免后端接口变动导致返工。

1. P5：每个托管域名独立签发 `主域名 + 泛域名`（#8 添加账号后自动创建签发任务）；去掉默认 `--force`（#11）；并发去重与最多两个并行；精确部署匹配（`a.b.example.com` 不匹配，#9）；版本化目录 + 原子切换 + 重载失败回滚（#10）；续期调度（面板调度 + systemd timer 兜底）与到期告警；证书中心界面数据。
2. P2：Vue 3 + Vite + Naive UI 重构，产物内嵌二进制。
3. P6：DNS 解析记录管理（复用 `DnsProvider` 记录接口）、DDNS、解析监控与故障切换。

## 6.1 协作提醒

同一工作区存在并行改动（安装/升级脚本、`health` 命令、WebSocket 来源校验、工具目录限制、`panel-web` 脚手架）。提交时只 `git add` 自己负责的文件，避免把对方未完成的改动一并提交；混合文件需先确认整树可编译且测试通过。



## 7. 约束提醒

- 不提交真实账号、DNS 密钥、证书私钥、密码和测试服务器数据。
- 不下载、安装或使用 PHP。
- 未经授权不在生产服务器执行破坏性测试、切换 DNS 或覆盖现有证书。
- 宝塔参考页面含真实服务器数据与第三方资源，不得打包进产品。
