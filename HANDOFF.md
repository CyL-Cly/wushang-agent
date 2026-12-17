# HANDOFF

> 交接文档：记录当前进度、已验证功能、未完成项目、测试结果与下一个阶段。每次阶段完成后更新。

## 1. 当前位置

- 分支：`feat/server-panel`
- 起点：`660a2bb`（`feat(panel): server panel subcommand with sites, files, security, docker, terminal and web UI`）
- 检查点标签：`checkpoint/pre-server-panel-dev`
- 当前阶段：**P1 完成（已提交），P3 部分完成，下一步 P3 收尾 → P4 → P5**

## 2. 环境与构建

| 用途 | 主机 | 说明 |
|---|---|---|
| 开发 | 本地 Windows | `E:\code\multi-platform\wushang\agent` |
| 编译/测试 | `ssh hs`（Ubuntu 24.04） | 源码同步到 `/root/ws-src`，构建目录 `/root/ws-src/build/linux` |
| 多发行版验证 | `ssh cnb-e7d-…@cnb.space` | 无本地工具链，用 Docker 容器构建 |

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
| 面板单元测试 | 通过 | `ctest --test-dir build/linux`，1/1（`tests/panel.cpp`） |
| 面板接口冒烟测试 | 通过 36/36 | `bash tests/panel_smoke.sh ./build/linux/wushang-agent` |
| 默认启动面板 | 通过 | 直接运行即监听，无 `panel` 子命令（退出码 2） |
| 随机安全入口 | 通过 | 入口前缀下页面/资源/API/WebSocket 可用，错误入口返回无特征 404 |
| 登录、限速、封禁、解封 | 通过 | 冒烟测试 4 + 1 项 |
| 会话（过期、空闲、下线、撤销） | 通过 | 冒烟测试 4 项 |
| 只读账号后端强制 | 通过 | 冒烟测试 4 项（含 WebSocket 拒绝） |
| CLI（`info` / `reset-entry` / `reset-network` / `doctor` 等） | 通过 | 冒烟测试 CLI 段，含锁定后 `reset-network` 恢复 |
| 自签名 HTTPS | 通过 | `selfcert::generate`，ECDSA P-256 + 主机名/IP SAN |
| 旧前端入口兼容 | 通过 | `https://127.0.0.1:18998/<entry>/` 返回相对资源引用，`app.js` / `style.css` 均 200 |

冒烟测试使用独立 `--data-dir`（`/tmp/...`）与端口 18999；**hs 上 8888 端口有用户自己的 `wushang-agent` 实例（nginx 80/443、redis 6379、python3 9000 同时在跑），不要触碰。**

尚未验证：Linux 实机完整功能、四家 DNS 联调、证书签发闭环、浏览器自动化。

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
- 迁移：`schema_migrations` + `runMigrations()`，v1 baseline、v2 auth-hardening、v3 audit-log、v4 dns-accounts-and-zones、v5 ssl-automation、v6 persistent-tasks；`schemaVersion()` = 6。

## 3.2 本阶段额外修复

- `redactSecrets` 由 `std::regex` 改为手写扫描（`(?i)` 会导致启动抛异常）。
- `doctor` 端口检查：识别“已被 wushang-agent 占用”为通过、他人占用为失败、缺 `ss` 时跳过。

## 3.3 仍未完成

- 已知问题 #3：`api_dns.cpp` 仍把 DNS 凭据明文写入 `dns_accounts.credentials`（`credentials_enc` 列已存在）。
- 已知问题 #6 / #7 / #8 / #9 / #10 / #11 / #12 / #13 / #14：见 `PLAN.md` 第三节。
- `.cnb.yml` 的 install-deps 未包含 `libargon2-dev`，CI 构建会在新 CMake 检查处失败（P16 前需补）。
- `packaging/install.sh`、`update.sh`、`wushang-agent.service` 仍依赖监控配对与严格文件系统保护（P16）。
- 旧前端 `panel-web` 仅做了安全入口前缀兼容，其余仍为原生 JS 单文件，待 P2 重构。


## 4. 现状盘点（静态审查结论，P1 后更新）

- 后端 `src/panel` 仍有多个大单文件（`api_sites.cpp` 53 KB、`api_software.cpp` 35 KB、`api_dns.cpp` 34 KB），后续按计划第十四章逐步拆分。
- 前端 `panel-web` 仍为单文件 `app.js`（约 139 KB）+ `index.html` + `style.css`，待 P2 全面重构；当前仅做了安全入口前缀兼容。
- 数据库已有版本化迁移；DNS 凭据仍为明文 JSON。
- 任务系统仍为进程内内存任务，重启丢失。
- 面板已可直接运行启动；安装脚本仍依赖监控配对（待 P16）。


## 5. 已知问题（第一批修复）

见 `PLAN.md` 第三节。已定位位置：

| # | 位置 |
|---|---|
| 1 | `src/panel/panel_main.cpp` `randomPassword()`：`alphabet` 实际 56 字符，取模使用 69 |
| 2 | `src/panel/util.cpp` 随机数实现（`std::rand()` 回退） |
| 3 | `src/panel/store.cpp` `dns_accounts.credentials` 明文 |
| 4 | `src/panel/api_core.cpp` 设置读取接口仅过滤邮件密码 |
| 5 | `src/panel/api_terminal.cpp` WebSocket 鉴权 |
| 6 | `src/panel/api_dns.cpp` `providerDomains()` 未分页 |
| 7 | `src/panel/api_dns.cpp` `tencentcloud` / `huaweicloud` `canList=false` |
| 8 | `src/panel/api_dns.cpp` `dnsAccountAdd()` |
| 9 | `src/panel/api_dns.cpp` `applyToMatchingSites()` 后缀匹配 |
| 10 | `src/panel/api_sites.cpp` `applySiteCertFiles()` 文件复制 |
| 11 | `src/panel/api_dns.cpp` `buildIssueScript()` `--force` |
| 12 | `src/panel/api_common.cpp` 任务实现 |
| 13 | `packaging/install.sh`、`packaging/update.sh` |
| 14 | `packaging/wushang-agent.service` |
| 15 | `CMakeLists.txt` 面板条件与 `src/app/main.cpp` 入口条件 |

## 6. 下一个阶段

计划顺序为 P2（Vue 3 前端）。考虑到 P3 剩余项（DNS 凭据加密、持久化任务）是 P4/P5 的直接前置，且 P2 若先做会因后端 API 仍在变动而返工，**建议先完成 P3 收尾 → P4 → P5，再做 P2 前端重构**。若需按原顺序执行，P2 也可先行，接口以 `src/panel/api_*.cpp` 为准。

1. P3 收尾：`api_dns.cpp` 改用 `credentials_enc` + `crypto::seal`；任务系统持久化（`tasks` / `task_runs` / `task_logs`，8 种状态、互斥锁、重启恢复）。
2. P4：统一 `DnsProvider` 接口；Cloudflare / 阿里云 / 腾讯云 API 3.0 / 华为云完整分页；账号验证、限流重试、错误中文提示；首次立即同步 + 每 6 小时同步 + 立即同步；多账号同域名归属冲突。
3. P5：每域名独立签发 `主域名 + 泛域名`；去掉默认 `--force`；并发去重与最多两个并行；精确部署匹配；版本化目录 + 原子切换 + 重载失败回滚；续期调度与到期告警。


## 7. 约束提醒

- 不提交真实账号、DNS 密钥、证书私钥、密码和测试服务器数据。
- 不下载、安装或使用 PHP。
- 未经授权不在生产服务器执行破坏性测试、切换 DNS 或覆盖现有证书。
- 宝塔参考页面含真实服务器数据与第三方资源，不得打包进产品。
