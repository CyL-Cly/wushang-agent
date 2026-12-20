# 无伤 Linux 服务器管理面板阶段交接

> 交接文档：记录当前进度、已验证功能、未完成项目、测试结果与下一个阶段。每次阶段完成后更新。

> 下文保留开发阶段的分支、计划和验证记录。当前安装方式见[项目首页](README.md)，日常操作见[无伤面板使用指南](docs/linux-panel.md)。

## 1. 当前位置

- 分支：`feat/server-panel`
- 起点：`660a2bb`（`feat(panel): server panel subcommand with sites, files, security, docker, terminal and web UI`）
- 检查点标签：`checkpoint/pre-server-panel-dev`、`checkpoint/before-p6-continue`（d7b495b+，接收工作区并行改动）、`checkpoint/before-p2-continue`（P2 脚手架与资源内嵌 WIP）
- 当前 HEAD：`c8fda29`（P7b 第 2 步：站点设置全集渲染进 Nginx 配置 + Basic Auth 哈希存储，10 文件 +1103/−28；另有仅文档提交），已推送 `origin/feat/server-panel`；前序 `cecfc93`（P7b 第 1 步：站点模型拆分与迁移 v12，19 文件 +2484/−814）、`a61581e`（并行改动：远端控制授权等），P7a 为 `d2a79c2`，前序 `5df6877`（P2 前端全模块页面）。远端：`origin=https://github.com/CyL-Cly/wushang-agent.git`、`cnb=https://cnb.cool/runner_action/agent.git`；已配置 `http.https://github.com.proxy=http://127.0.0.1:8848`。推送结果用 `git rev-list --left-right --count origin/feat/server-panel...HEAD` 核验（当前 `0 0`）。
- 当前阶段：**P7b 第 2 步完成（站点设置全集已接入 `sites/render.cpp`，单元/冒烟/cnb 实机验证通过）；下一步 P7b 第 3 步：站点设置前端页面（P2 风格），或 P8 Node 项目**
- 注意：同一工作区曾有另一路并行改动（安装/升级脚本、`health` 命令、WebSocket 来源校验、工具目录限制、`panel-web` 脚手架等），已在 `checkpoint/before-p6-continue` 一并提交保存，后续提交前仍需检查 `git status`，避免混入无关改动。
- P5/P6 已知外部限制：四家 DNS 真实凭据、授权测试域名未提供；真实 ACME 成功签发、泛域名同名 TXT 共存、续期闭环，以及真实服务商下的 DNS 记录写入 / DDNS / 故障切换均未实机验证。**（真实站点证书部署已在 P7a 期间用手动上传证书补验，见 3.9）**
- P2 已知限制：新增页面只完成了类型检查、构建、内嵌与资源可访问性验证，**浏览器端到端回归（登录、建站、证书、文件、终端、Docker、软件安装、备份恢复、设置、深色模式、移动端布局）尚未执行**；安全/WAF/软件商店等写入类接口此前仅按处理器源码对接，未做端到端写入测试。
- 历史验证时，CNB 上运行的 OpenResty 占用了 80/443 端口，导致 `PanelSsl.DeploymentMatchesOnlyFullyCoveredSites` 跳过。每日重置后请重新检查端口和服务状态。

## 2. 环境与构建

### 获取当天的测试机

Linux 编译和测试使用 [runner_action/wushang-agent](https://cnb.cool/runner_action/wushang-agent) 的 CNB 云开发机。**测试机每日重置**，每次开始测试或连接失效时重新获取 SSH 入口。重置后需要重新检查依赖、同步源码和构建前端，需保留的日志及产物请提前取回本地。

在本地 Windows PowerShell 运行 `& 'E:\code\Go\wmymachine\cnbws.exe'` 会返回一个运行中工作区的 SSH 命令。多个仓库同时开机时可能选中其他项目，建议按仓库筛选。以下命令用 `-raw` 只取连接目标，后续 SSH 和 SCP 共用 `$target`。

```powershell
$repo = 'runner_action/wushang-agent'
$cnbws = 'E:\code\Go\wmymachine\cnbws.exe'
$target = & $cnbws -repo $repo -raw
if ($LASTEXITCODE -ne 0 -or $target -notmatch '^cnb-[a-zA-Z0-9._-]+@cnb\.space$') { throw '当前仓库没有可用的 SSH 入口，请按下文查询或启动工作区' }
ssh $target 'uname -sm && nproc && cat /etc/os-release'
```

已有可用工作区时直接跳到「同步与测试」。工具只查询已运行的工作区，未开机时按下节操作。

### 用 CNB API 查询和手动开机

按 [CNB OpenAPI](https://api.cnb.cool/swagger.json) 的 Workspace 接口，先查询 `main` 分支运行中的工作区。示例优先读取当前进程的 `CNB_TOKEN`，否则使用 Git 凭证管理器保存的 CNB 凭证。不要输出或提交令牌。

```powershell
$repo = 'runner_action/wushang-agent'
$api = 'https://api.cnb.cool'
$token = $env:CNB_TOKEN
if (!$token) {
    $cred = "protocol=https`nhost=cnb.cool`n`n" | git credential fill
    $token = ($cred | Where-Object { $_ -like 'password=*' }) -replace '^password=', ''
}
if (!$token) { throw '缺少 CNB 凭证' }
$headers = @{ Authorization = "Bearer $token"; Accept = 'application/vnd.cnb.api+json' }
$listUri = "$api/workspace/list?slug=$repo&branch=main&status=running"
$running = Invoke-RestMethod -Uri $listUri -Headers $headers -ErrorAction Stop
$running.list | Select-Object slug, branch, status, sn
```

确认查询成功且没有运行中的工作区，再手动执行以下命令开机。启动后如 SSH 尚未就绪，稍后重新查询，避免重复提交启动请求。

```powershell
if ($running.total -eq 0) {
    $start = Invoke-RestMethod -Method Post -Uri "$api/$repo/-/workspace/start" -Headers $headers `
        -ContentType 'application/json' -Body '{"branch":"main"}' -ErrorAction Stop
    $start | Select-Object sn, message
}
```

再次查询并按工作区编号获取 SSH 入口。若列表有多个实例，可将 `-sn` 的值换成选定的编号。

```powershell
$running = Invoke-RestMethod -Uri $listUri -Headers $headers -ErrorAction Stop
$ws = $running.list | Where-Object { $_.slug -eq $repo -and $_.branch -eq 'main' } | Select-Object -First 1
if (!$ws) { throw '工作区尚未就绪，请稍后重新查询' }
$cnbws = 'E:\code\Go\wmymachine\cnbws.exe'
$target = & $cnbws -repo $repo -sn $ws.sn -raw
if ($LASTEXITCODE -ne 0 -or !$target) { throw 'SSH 尚未就绪，请稍后重试' }
ssh $target 'uname -sm && nproc'
```

| 操作 | API | 令牌权限 |
|---|---|---|
| 查询工作区 | `GET /workspace/list` | `account-engage:r` |
| 启动工作区 | `POST /{repo}/-/workspace/start` | `repo-cnb-trigger:rw` |
| 查询 SSH 详情 | `GET /{repo}/-/workspace/detail/{sn}` | `repo-cnb-detail:r` |

列表查询成功但详情返回 `403 Token scope not match` 时，检查详情权限。也可使用已配置相应凭证的 `cnbws.exe` 按编号查询。若设置了 `CNB_TOKEN`，工具会优先使用该令牌。

### 同步与测试

用 `ssh $target` 登录检查工具链。若 Debian 测试机缺少构建依赖，可在远端以 root 执行以下命令。

```bash
apt-get update && apt-get install -y build-essential cmake ninja-build pkg-config protobuf-compiler \
  libprotobuf-dev libwebsockets-dev libtomlplusplus-dev libcurl4-openssl-dev \
  libssl-dev libsqlite3-dev libcap-dev libsystemd-dev libgtest-dev zlib1g-dev \
  libargon2-dev libidn2-dev zip unzip tar curl wget ca-certificates git sqlite3 openssl
```

返回本地 PowerShell，构建面板前端并同步当前提交的源码。首次使用时先在 `panel-web` 目录运行 `npm.cmd ci`。此示例打包 Git 的 `HEAD` 和本地 `panel-web/dist`，未提交的后端修改不会进入测试包。

```powershell
Set-Location 'E:\code\multi-platform\wushang\agent'
npm.cmd --prefix panel-web run build
if ($LASTEXITCODE -ne 0) { throw '前端构建失败' }
$t = Join-Path $env:TEMP 'wushang-agent-test.tar'
git archive --format=tar --output=$t HEAD CMakeLists.txt cmake include protocol src tests third_party packaging README.md LICENSE NOTICE
if ($LASTEXITCODE -ne 0) { throw '源码打包失败' }
tar.exe -rf $t panel-web/dist
if ($LASTEXITCODE -ne 0) { throw '前端产物打包失败' }
scp -q $t "${target}:/tmp/wushang-agent-test.tar"
if ($LASTEXITCODE -ne 0) { throw '上传失败' }
ssh $target 'mkdir -p /root/ws-src && tar -xf /tmp/wushang-agent-test.tar -C /root/ws-src && cd /root/ws-src && cmake -S . -B build/linux -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON && cmake --build build/linux --parallel $(nproc) && ctest --test-dir build/linux --output-on-failure'
```

需要单独执行单元测试或面板冒烟测试时，在本地 PowerShell 运行以下命令。冒烟测试默认使用 18999 端口和独立的临时数据目录。

```powershell
ssh $target 'cd /root/ws-src && ./build/linux/unit'
ssh $target 'cd /root/ws-src && bash tests/panel_smoke.sh ./build/linux/wushang-agent'
```

## 3. 已验证

2026-12-19 按第 2 节查询并复用 `runner_action/wushang-agent` 的 `main` 工作区。Linux Release 构建通过，测试代码对应 `a613ef6`。99 项单元测试中 97 项通过，跳过 `Access.OfflinePinnedDatabases` 和 `Access.LiveLookup`。8 项 DNS 自动化测试全部通过，含建站时预览公网 IP 和保护已有解析记录。面板冒烟测试通过 116 项，失败 0 项。本次未调用开机接口，也未向真实 DNS 服务商写入记录。

下表及后续章节的 `hs` 和 CNB 环境信息仅记录当时的验证条件。当前测试机按第 2 节获取。

| 项目 | 结果 | 验证方式 |
|---|---|---|
| Linux Release 构建 | 通过 | hs（Ubuntu 24.04，g++ 13.3，cmake 3.28） |
| 面板单元测试 | 新增通过，另有 1 项既有失败 | cnb：`./build/linux/unit`，84 项（80 通过 / 3 跳过 / 1 失败）；新增 `PanelSites.*` 11 项全过；失败项为 `Manager.ServiceNamesDoNotNeedIndividualAuthorization`（`tests/core.cpp:112`，`language-server@1.service`），属 P7a 后的并行改动遗留，与站点拆分无关，未处理 |
| 面板接口冒烟测试 | 通过 128/128 | cnb：`bash tests/panel_smoke.sh ./build/linux/wushang-agent`（P7 15 项 Web 服务器 + P7b 第 1 步 9 项站点设置/代理规则/历史版本校验 + P7b 第 2 步 12 项站点设置校验） |
| 前端类型检查与构建 | 通过 | 本地 `cd panel-web; npm run build`（vue-tsc 严格模式 + vite，exit 0） |
| 前端资源内嵌 | 通过 | cnb 构建输出 `Embedded 214 panel web assets`，单二进制可运行 |
| 新页面资源可访问 | 通过 | cnb 实机：`/<entry>/` 返回新版 `index.html`；`MonitorView` / `WafView` / `LogsView` / `SoftwareView` / `ServicesView` / `BackupView` / `AccountsView` / `SettingsView` / `FilesView` / `DockerView` / `CronView` / `SecurityView` 的 js/css 分包均返回 200 |
| 默认启动面板 | 通过 | 直接运行即监听，无 `panel` 子命令（退出码 2） |
| 随机安全入口 | 通过 | 入口前缀下页面/资源/API/WebSocket 可用，错误入口返回无特征 404 |
| 登录、限速、封禁、解封 | 通过 | 冒烟测试 4 + 1 项 |
| 会话（过期、空闲、下线、撤销） | 通过 | 冒烟测试 4 项 |
| 只读账号后端强制 | 通过 | 冒烟测试 4 项（含 WebSocket 拒绝） |
| CLI（`info` / `reset-entry` / `reset-network` / `doctor` 等） | 通过 | 冒烟测试 CLI 段，含锁定后 `reset-network` 恢复 |
| 自签名 HTTPS | 通过 | `selfcert::generate`，ECDSA P-256 + 主机名/IP SAN |
| 前端安全入口前缀 | 通过 | `https://127.0.0.1:18998/<entry>/` 返回新版 `index.html`（相对资源引用），API 与 WebSocket 统一走 `apiUrl()` / `wsUrl()` 前缀；旧版原生 `app.js` / `style.css` 已在 P2 删除 |
| DNS 凭据加密 | 通过 | 单元测试覆盖 `crypto::seal`；账号接口只返回脱敏值 |
| 持久化任务 | 通过 | 单元测试覆盖落库、互斥锁、失败释放锁、重启恢复（已注册/未注册）、重试限制 |
| 四家 DNS 域名分页与签名 | 通过（模拟 API） | 单元测试：Cloudflare 3 页 / 阿里云 250 域名 / 腾讯云 TC3 签名 250 域名 / 华为云 SDK-HMAC 503 域名；权限不足识别 |
| DNS-01 验证记录 | 通过（模拟 API） | 单元测试：仅删除本次任务自己的 TXT 值，同名其他记录保留 |
| 域名同步与失联标记 | 通过 | 单元测试：新增/更新/失联、幂等重跑、`dns_zones` 落库 |
| 新增 DNS 接口实机 | 通过 | hs 上启动面板实测：`/api/dns/providers`（腾讯云、华为云 `can_list=true`）、添加账号后自动创建 `dns-sync` 任务、错误凭据写入 `last_error`、`GET /api/dns/zones` 200、手动同步返回任务 |
| 手动上传证书与校验 | 通过 | hs 实机：上传 `主域名 + 泛域名` 自签名证书成功；私钥不匹配、证书未覆盖目标域名均返回 400；列表含 `provider=manual`、SAN、issuer、fingerprint、algorithm、版本与 `deployed_sites` |
| 证书版本与回滚 | 通过 | 版本列表标记 `active`；回滚到已有版本 200；回滚到不存在版本 400 |
| 证书下载权限 | 通过 | 管理员下载证书 200；只读账号下载证书与私钥均 403；不存在证书 404 |
| 有效证书跳过重复申请 | 通过 | 手动上传的完整证书在签发请求中返回“已有有效证书，未重复申请” |
| acme.sh 固定版本与隔离 | 通过 | staging 任务自动安装 `3.1.0` 到 `/www/server/wushang/acme-staging` 并连接 Let’s Encrypt staging；因 `example.com` 域名策略被 CA 拒绝，未创建 DNS 记录 |
| 签发失败记录 | 通过 | 失败后 `dns_certs` / `acme_orders` / `renewal_history` 均有记录，任务 `failed`，无遗留 `issue-*.sh` |
| 部署匹配规则 | 通过 | 无 Web 服务器时：完全覆盖站点 `matched=1` + 明确错误“未安装 Web 服务器”、`deployed=0`、未写 binding；锁定站点 `skipped_locked=1`；含未覆盖域名的站点 `matched=0` |
| 崩溃后任务恢复 | 通过 | `kill -9` 面板后重启，in-flight `ssl-issue` 任务重新排队（attempts 1→2）并再次执行；`resetInterruptedCerts()` 将无活动任务的 `issuing` 证书标记为 `failed` |
| 证书任务并发上限 | 通过 | 4 个签发任务同时创建时最多 2 个 `running`、其余保持 `pending`（等待中） |
| 面板自身证书绑定 | 通过 | `POST /api/certificates/:id/panel` 返回 200 并重绑监听；`openssl s_client` 实际提供的指纹与证书中心一致；只读账号 403；后续部署会同步刷新面板证书且只保留一条面板绑定 |
| Web 服务器版本化安装 | 通过（实机） | cnb：`POST /api/webserver/install`（openresty 1.31.9.1）→ staging 编译 → 激活 → 标记 `current=1.31.9.1` → staging 清理；`nginx -v` 为 `openresty/1.31.9.1`，主进程监听 80 |
| 版本切换与回滚 | 通过（实机） | 再装 1.27.1.2 → `current=1.27.1.2`、`previous=1.31.9.1`、`stored=[1.31.9.1]`；`POST /api/webserver/rollback` → `current=1.31.9.1`、`previous=1.27.1.2`、`stored` 含两个版本，进程保持运行 |
| 主配置历史与恢复 | 通过（实机） | 两次保存 → 历史 2 条 `save`；读取 revision 成功；`POST /api/webserver/config/restore`（数字 ts）恢复成功并追加 `restore` 记录；`nginx -t` 通过 |
| 站点配置历史与恢复 | 通过（实机） | 建站即写入 `create` 历史；`POST /api/sites/:id/config/restore` 成功并追加 `restore`；站点恢复后仍返回 200 |
| 真实站点与证书部署 | 通过（实机） | cnb 已装 OpenResty：创建静态站点后 `Host: p7test.local` 返回 200；手动上传自签名证书（主域名 + 泛域名）后自动部署，HTTPS 返回 200，`openssl s_client` 指纹与证书中心一致 |
| 站点模型拆分与迁移 v12 | 通过 | 单元测试 `PanelSites.*` 6 项：域名规范化与解析、设置默认值/严格校验/合并、代理规则读写与旧 `rewrite` 双向兼容、v12 回填幂等、站点增删改与版本快照、渲染输出兼容 `location ^~` 及 exact/regex/绝对目标规则 |
| 迁移 v12 实机 | 通过（实机） | cnb 现网面板（`/var/lib/wushang/panel`，8888）换新二进制重启：`schema_migrations` 最高版本 12 `site-model`，`sites` 新增 `settings` / `default_site` / `expires_at`，`site_domains` / `proxy_rules` / `site_versions` 建表成功 |
| 站点设置/代理规则/历史版本接口 | 通过（实机） | cnb 实机：创建代理站点生成 `location ^~ /api` 与 WebSocket 头，`nginx -t` 通过；`POST /api/sites/1/settings` 写入 gzip、index_files、static_cache、http2、default_site、expires_at 并返回 `expired:true`；`POST /api/sites/1/proxy-rules` 写入 exact/regex/websocket 规则后渲染出 `location =` / `location ~`、绝对目标与 `proxy_read_timeout 30s`；`GET versions` 返回 3 条快照，`POST versions/restore {"vid":1}` 恢复后规则/设置/conf 一并回退并追加 `restore` 快照；删除站点后 conf 文件与三张子表清零，`curl -H 'Host: p7test.local' http://127.0.0.1/` 返回 200 |
| 编译依赖兼容性 | 已修复 | Debian 13 无 `libpcre3-dev` 候选导致安装任务失败；改为必需 `libpcre2-dev`、`libpcre3-dev` 仅尽力安装 |
| 站点设置渲染行为（P7b 第 2 步） | 通过（实机） | cnb 端口 18996 独立实例 + OpenResty，73 项断言全过：Basic Auth 401/realm/200/错误密码 401、重定向 302 与目标、禁止路径 403、目录浏览、伪静态落到自定义 404 页、自定义响应头、gzip、`Cache-Control: max-age=2592000`、防盗链 403 / 自身与白名单 Referer 放行、缓存扩展名不受防盗链影响、限速 503 与解除后恢复、`default_server` 增删且 `nginx -t` 通过、访问/错误日志开关、到期停用 503 与清除到期后恢复、只读账号写设置 403、删除站点后 conf / htpasswd / DB 记录清零 |
| 站点设置能力检测 | 通过（实机） | `GET /api/sites/:id/settings` 返回 `capabilities`；本机 OpenResty 1.31.9.1 报告 `brotli:false`、`http3:false`，对应指令按能力缺失不输出 |
| 版本切换路径正确性 | 已修复 | 改为 `--prefix=<活动前缀>` + `make install DESTDIR=<staging>`，避免编译期路径指向已删除的 staging 目录；OpenResty rpath 同时包含活动与 staging 路径 |
| systemd 不可用环境 | 已修复 | 以 `/run/systemd/system` 判断是否使用 systemctl；容器内直接以二进制启停，不写 unit、不误判激活失败 |

冒烟测试使用独立 `--data-dir`（`/tmp/...`）与端口 18999，测试前检查端口占用，避开默认面板端口 8888。

尚未验证：四家 DNS 真实凭据联调、真实 ACME 成功签发与续期闭环、已安装 Web 服务器下的真实站点部署、浏览器自动化。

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

## 3.5 P5 实现要点

- 新增 `src/panel/dns/catalog.{hpp,cpp}`：统一服务商字段目录、凭据映射、acme.sh 环境变量与插件映射。
- 新增 `src/panel/ssl/cert.{hpp,cpp}`：OpenSSL 解析有效期 / SAN / issuer / SHA-256 指纹 / 算法、私钥匹配校验、单标签通配符覆盖、续期窗口、CA 名称识别、`<certs>/dns/<domain>/v<timestamp>/` 版本目录、`current` 符号链接原子切换、版本列表 / 激活 / 清理。
- 新增 `src/panel/ssl/issue.{hpp,cpp}`：acme.sh 生产 `/www/server/wushang/acme` 与测试 `/www/server/wushang/acme-staging` 独立 home、固定版本设置键 `acme_version`（默认 `3.1.0`）、签发脚本（凭据仅经环境变量传入，脚本写入数据目录并在运行后删除，启动时清理遗留 `issue-*.sh`）、证书/私钥/覆盖校验、版本安装、站点部署、失败回滚、实际 TLS 指纹校验、自动签发规划 `planAutoIssue()`、续期调度与到期告警。
- 自动签发规划只处理 `dns_zones` 中 `lost=0 / authoritative=1 / auto_issue=1` 的域名；已有证书必须同时覆盖主域名与泛域名才算完整；续期优先读取 acme.sh 的 `Le_NextRenewTime`，否则使用剩余生命周期三分之一规则；每个域名独立任务，失败互不影响。
- 部署规则：站点全部绑定域名都被覆盖才部署；`sites.cert_locked=1` 跳过；先 staging → Web 配置测试 → 重载，失败恢复旧证书；成功后才写 `certificate_bindings` 与 `sites.cert_id`；部署后校验服务器实际提供的指纹。
- 面板自身证书：`POST /api/certificates/:id/panel` 显式绑定（绑定域名存在时要求证书覆盖），写入 `panel_cert_file` / `panel_key_file` 并重绑监听；面板绑定只有一条，后续部署/续期会同步刷新。
- 手动证书：`POST /api/certificates/upload`（校验 PEM、解析、私钥匹配、域名覆盖、未过期），`provider=manual`、`auto_renew=0`，不进入 ACME 续期但仍参与到期告警；下载（证书 / 私钥）仅管理员并写审计。
- 证书中心接口：`GET /api/certificates`（`status`、`q`）、`POST /api/certificates/issue|renew|upload`、`POST /api/certificates/:id`（自动续期开关）、`POST /api/certificates/:id/deploy`（支持 `ids` 批量）、`GET /api/certificates/:id/versions`、`POST /api/certificates/:id/rollback`、`GET /api/certificates/:id/download`、`POST /api/certificates/:id/panel`；旧 `/api/dns/certs/*` 保持兼容。
- 任务与恢复：证书任务 kind `ssl-issue`（旧兼容 kind `dns-ssl`），锁 `cert:<domain>`；`setKindConcurrencyLimit("ssl-issue", 2)` 使排队任务保持 `pending`；`dbLockBusy` 支持排除自身任务；启动顺序改为先监听成功，再 `recoverTasks()` → `resetInterruptedCerts()` → `startDnsSchedulers()`；监听与 accept socket 设置 `SOCK_CLOEXEC`，避免崩溃后孤儿进程占用端口。
- 迁移 v9：在已有 v5 表上用 `addColumnIfMissing` 增量补列（`dns_certs`：`san`/`issuer`/`fingerprint`/`algorithm`/`next_renew`/`last_renew`/`last_renew_result`/`last_alert`/`staging`；`sites`：`cert_locked`/`cert_id`；`certificate_versions`：`domain`/`version_name`；`certificate_bindings`：`status`），并建立 `(domain, version_name)` 与 `(domain, target_id)` 索引。**注意：v9 不能用原始建表 SQL，否则与 v5 既有表结构冲突导致迁移事务回滚。**
- 告警：`logsDir()/ssl-alerts.log` 追加写入；`dueAlertThreshold()` 按 14/7/3/1 阈值首次进入窗口触发，签发成功后重置 `last_alert=0`。
- IDN：`normalizeDomain()` 对非 ASCII 域名调用 `idn2` 转 punycode，缺少 `idn2` 或转换失败视为无效域名。

## 3.6 本阶段额外修复

- JSON 临时对象悬空：`for (auto &d : Json::parseOr(...).arr())` 遍历已销毁的临时对象，导致站点域名解析为空、部署永远 `matched=0`；改为先保存 `Json` 命名变量再遍历（`api_dns.cpp`、`ssl/issue.cpp`）。
- 部署统计不完整：原实现遇到第一个 staging 失败即 `break`，后续锁定/匹配站点未被统计；改为先完整收集匹配与锁定站点，再统一 staging。
- 错误消息求值顺序：`check(fn(err), "…" + err)` 可能在 `err` 填充前构造消息，实际返回空错误；改为先保存 bool 再构造消息。
- 部署校验并发上限：原先任务线程一启动就标记 `running`，排队任务被显示为运行中；改为按 kind 限流，等待中的任务保持 `pending`。

## 3.7 P6 实现要点

- 新增 `src/panel/api_dns_auto.{hpp,cpp}`：DDNS、健康检查、故障切换全部 HTTP 接口，并在 `registerDnsRoutes()` 末尾调用 `registerDnsAutomationRoutes()`。
- 新增 `src/panel/dns/records.{hpp,cpp}`（来自并行 WIP，本次接入并补测试）：记录规范化/校验（A/AAAA/CNAME/MX/TXT/NS/SRV/CAA）、冲突检测（CNAME 互斥 / 重复）、缓存 `dns_records` 刷新、CRUD（华为云多值记录集按值合并/拆分）、`replaceAddress`、`createSiteRecords`、`findZoneForHost`、解析检测 `resolveCheck`（dig/nslookup 回退）、`dns_record_history` 历史。
- `api_dns.cpp` 注册 `/api/dns/records`（GET/POST）、`/sync`、`/batch`、`/import`、`/export`、`/history`、`/check`、`/replace-ip`、`/:id`（POST/DELETE）；静态路径先于 `:id` 注册。
- `api_sites.cpp` `sitesCreate` 支持 `create_dns: true`：对站点域名逐个匹配已同步托管域名（最长后缀、`authoritative=1`、`lost=0`）并创建 A/AAAA 记录（IP 取 `dns_ip`，否则取设置 `server_ip`），返回 `dns.created/errors/count`。
- 新增 `src/panel/dns/automation.{hpp,cpp}`：
  - 地址检测 `detectAddress`：`public4` / `public6` 通过可注入的 HTTP 获取器（默认 curl，多回显服务依次尝试，禁用代理）；`interface` 通过 `getifaddrs` 读取指定网卡或默认路由网卡（IPv6 跳过链路本地/回环）。
  - DDNS `runDdnsRule`：检测地址 → 刷新记录 → 相同地址跳过不提交 → 变化则更新（不存在则创建）→ `resolveCheck` 验证 → `ddns_history` + `last_ip/last_change/last_result`；失败写 `logs/notifications.log`。
  - 健康检查 `probeTarget`：HTTP/HTTPS 使用 curl `CURLOPT_RESOLVE` 把域名固定到目标 IP（保留 Host 与 TLS SNI），不跟随重定向、不校验证书，支持状态码（单值/范围/列表，空=2xx/3xx）与响应体包含匹配；TCP 为非阻塞 connect + poll；探测函数可注入以便测试。
  - 故障切换 `evaluateFailoverRule`：始终探测主 IP；连续失败达 `fail_threshold` 且不在冷却期 → 自动切到第一个备用 IP；主服务器连续恢复达 `recover_threshold` 且开启 `auto_failback` → 自动回切；`manual` 模式只检测不改记录；`manualSwitchFailover` 手动切换；结果写入 `failover_history` 与 `health_checks`（每策略保留最近 1000 条）。
  - 互斥 `checkRecordControlConflict`：同一（zone_id, name, type）不能同时存在 DDNS 规则与故障切换策略，创建时校验。
  - 调度 `startAutomationScheduler()`：15 秒后开始，每 5 秒执行一次到期规则；已接入 `startDnsSchedulers()`。
- 迁移 v10 `dns_record_history`、v11 `dns-automation`（`ddns_rules`、`ddns_history`、`failover_rules`、`failover_history`、`health_checks`）；`schemaVersion()` = 11。
- 测试：`tests/panel.cpp` 新增 `PanelDnsRecords.*`（2 项）与 `PanelDnsAutomation.*`（6 项）；`tests/panel_smoke.sh` 新增 20 项 DNS 记录/DDNS/故障切换接口校验（总计 80 项）。`docs/dns-automation.md` 记录接口、字段默认值与单机离线限制。
- 修复 Debian 13 / g++14 下 `api_terminal.cpp` 缺少 `<algorithm>` 的编译错误（`std::clamp`）。

## 3.7.1 P2 前端实现要点（2026-12-18）

- `panel-web` 全面改为 Vue 3 + TypeScript + Vite + Naive UI + Pinia + vue-router（hash 路由）+ ECharts + xterm.js + Monaco；旧 `app.js` / `style.css` / 原生页面已删除。
- 结构：`src/api/client.ts`（统一 `request`/`get`/`post`/`del`/`upload`，自动附加安全入口前缀与 `X-Wushang` 头，`parseResponse` 统一解析 `{ok,data}`）、`src/api/modules.ts`（15 组类型化 API 封装 + 领域类型）、`src/composables/useAsync.ts`、`src/stores/*`、`src/router/{menu,index}.ts`、`src/layouts/MainLayout.vue`、`src/components/{TrendChart,CodeEditor,CommandPalette,TaskDrawer,TaskCard}.vue`、`src/views/**`。
- 页面清单（均已接入路由与菜单）：登录、首页、终端、后台任务；网站（全部网站、Web 服务器）；域名（域名列表、DNS 账号、DNS 解析、DDNS、解析监控、故障切换）；SSL 证书（证书列表）；文件、Docker、监控、安全、WAF、日志、计划任务、备份恢复、软件商店、系统服务、账号管理、设置。
- 资源内嵌：`cmake/embed_web.cmake` 在构建时把 `panel-web/dist` 全部文件（js/css/字体/图标/Monaco worker，共 212 个）生成 `panel_web_embed.cpp`，`src/panel/app/web_assets.hpp` 提供按需加载与缓存头；生产环境无需 Node.js，无任何外部 CDN。
- 图表通过 `TrendChart.vue` 动态 `import('echarts')` 按需加载；终端与编辑器同样按路由分包（xterm、Monaco 独立 chunk）。
- 后端对接依据：按 `src/panel/api_*.cpp` 处理器核对请求/响应字段；设置接口值均为字符串（布尔用 `"1"`/`"0"`），前端在 `SettingsView.vue` 内做类型转换。
- 本轮修复：`tests/panel.cpp` 的 `PanelCrypto.UnsealRejectsTamperedCiphertext` 偶发失败（篡改 base64 末尾只改填充位），改为翻转中段符号。
- 同步脚本（不进仓库）：本地 `sync.ps1`（打包源码 + 单独 scp `panel-web/dist` 到 cnb 并编译）。

## 3.9 P7a Web 服务器版本管理与配置历史实现要点（2026-12-18）

- 新增 `src/panel/webserver/manager.{hpp,cpp}`（纯函数、可单测）：模块目录（15 个：`http_ssl`、`http_v2`、`stream`、`realip`、`gzip_static`、`stub_status`、`sub`、`secure_link`、`mp4`、`dav`、`addition`、`gunzip`、`auth_request`、`random_index`、`slice`）、addon 目录（`echo` / `headers-more` / `set-misc`，仅 Nginx）、模块与插件清洗、版本号校验与数值比较、稳定路径布局、`nginx -V` 版本与编译参数解析（保留引号内的整段值）、上游版本列表（openresty.org / nginx.org，正则提取 + 数值降序 + 最多 30 个）、staging 编译脚本、systemd unit 内容、配置历史文件名解析/记录/列表/读取/清理。
- 版本布局：活动前缀仍为 `/www/server/<id>`；版本快照 `<prefix>/.wushang/versions/<version>/`；标记文件 `<prefix>/.wushang/current` 与 `previous`；staging 前缀 `<prefix>.staging-<version>`。版本相关路径：OpenResty 为 `nginx/sbin`、`nginx/modules`、`luajit`、`lualib`；Nginx 为 `sbin`、`modules`。配置、日志、html 在版本间共享，仅全新安装才从 staging 复制，已有安装只补缺失的 `mime.types`。
- 激活流程（`api_webserver.cpp` `activate()`）：先快照当前活动版本 → 替换版本相关路径 → `afterWebServerInstalled(id)`（写面板配置与 WAF Lua）→ 写 unit → `nginx -t` → 重启；任一步失败恢复旧版本并回滚标记。切换前先快照，因此任何时刻都保留可回滚版本。
- **编译前缀**：使用 `--prefix=<活动前缀>` + `make install DESTDIR=<staging>`，保证编译期路径（临时目录、默认日志、lua 库）在 staging 删除后仍有效；OpenResty 同时注入活动与 staging 两个 rpath。
- 新增 `src/panel/api_webserver.cpp` 与路由：`GET /api/webserver/versions`、`GET /api/webserver/status`、`GET /api/webserver/modules`、`POST /api/webserver/install|switch|rollback|version/remove|autostart`、`POST /api/webserver/config/test`、`GET /api/webserver/config/history|revision`、`POST /api/webserver/config/restore`、`GET /api/sites/:id/config/history|revision`、`POST /api/sites/:id/config/restore`。`startWebServerInstall()` 暴露在 `api.hpp`，`/api/software/install` 的 openresty/nginx 分支改为委托它（任务锁仍为 `software:<id>`）。
- `/api/webserver/action`、`/api/webserver/config`（GET/POST）新增 `id` 参数，可分别管理两个 Web 服务器；不传则使用当前生效的服务器。
- 配置历史存储在 `dataDir()/webserver-history/<kind>-<key>/<ts>__<note>.conf`，默认保留 20 个最新版本；主配置与站点配置分别在保存、创建、更新、恢复时记录；恢复会先写文件、`nginx -t`，失败恢复原文件，成功后重启并追加 `restore` 记录。**恢复接口的 `ts` 同时接受数字与字符串**（早期只接受字符串，前端会失败）。
- systemd 判定：仅当 `/run/systemd/system` 存在时才写 unit 并使用 `systemctl`；否则直接以二进制启停（容器环境）。
- 前端：`panel-web/src/api/modules.ts` 新增 `webserverApi` 与类型；`WebServerView.vue` 重写为服务器切换（OpenResty/Nginx）+ 运行状态 + 版本管理（列表/切换/删除/回滚/指定版本与模块安装）+ 编译参数与模块 + 主配置编辑与语法检查 + 主配置历史；`SitesView.vue` 站点抽屉「配置文件」页签新增配置历史查看与恢复。
- 测试：`tests/panel.cpp` 新增 `PanelWebServer.*`（3 项：版本与模块、布局与解析、安装脚本）；`tests/panel_smoke.sh` 新增 15 项 Web 服务器接口校验（合计 107 项）。`PanelSsl.DeploymentMatchesOnlyFullyCoveredSites` 增加 `GTEST_SKIP`（主机已装 Web 服务器时跳过）。

## 3.9.1 P7b 第 1 步：站点模型拆分与迁移 v12（2026-12-18）

- 新增 `src/panel/sites/`（6 个模块，加入 `core` 目标）：
  - `web.{hpp,cpp}`：`WebServer` 及 `makeWebServer` / `detectWebServer` / `webPid` / `webVersion` / `ensureWebConfigs` / `testWeb` / `testWebOk` / `reloadWeb` / `siteFile` / `certPath` / `keyPath`（仅 `/run/systemd/system` 存在时走 systemctl）。
  - `model.{hpp,cpp}`：`Site` / `SiteDomain`；域名解析与小写规范化；`siteFromRow`（`site_domains` 优先、旧 `domains` JSON 兜底；`proxy_rules` 为空时由旧 `rewrite` 派生）、`listSites` / `loadSite`、`siteJson`（保留全部旧字段，新增 `proxy_rules`、`domain_details`、`settings`、`default_site`、`expires_at`、`expired`）、`fillFromBody`、`insertSite` / `updateSite` / `deleteSite`、`syncSiteDomains`、`siteSnapshot`、`recordSiteVersion` / `recordSiteHistory`、`listSiteVersions` / `readSiteVersion`、`backfillSiteModel`。
  - `settings.{hpp,cpp}`：站点设置 JSON 的统一默认值 / 校验 / 合并。当前键：`index_files`、`run_dir`、`dir_listing`、`deny_paths`、`error_pages`、`static_cache`、`gzip`、`brotli`、`redirects`、`pseudo_static`、`hotlink`、`ip_rules`、`rate_limit`、`bandwidth_limit`、`response_headers`、`http2`、`http3`、`access_log`、`error_log`、`expire_action`。Basic Auth 暂未纳入（第 2 步与 htpasswd/哈希一起做，避免明文存储）。
  - `proxy.{hpp,cpp}`：`ProxyRule` 与 `proxy_rules` 读写；支持 `prefix | exact | regex`，目标为绝对 `http(s)://` 或相对 `proxy_target` 的 `/` 路径；`opts` 支持 `websocket` / `send_host` / `timeout` / `buffering` / `headers`。旧 `rewrite {from,to}` 与 `proxy_rules` 双向兼容（仅启用的 prefix、相对目标、无 opts 的规则会回显到 `rewrite`）。
  - `render.{hpp,cpp}`：`renderConf` / `applySite`（写文件 → `nginx -t` → 失败回滚 → 重载）。渲染已消费 `proxy_rules` 与 `settings.index_files` / `http2`，默认输出与旧实现一致；其余设置项目前只存储，渲染在第 2 步接入。
  - `waf.{hpp,cpp}`：原 `api_sites.cpp` 的 WAF Lua 与 6 条 `/api/waf*` 路由整体迁出（内部 `buildWafConfigFile` 与公开 `writeWafConfig` 区分命名）。
- `api_sites.cpp`（57.6 KB → 32.1 KB / 825 行）退化为路由与兼容层：保留原 21 条站点/Web/WAF 路由、`api.hpp` 的证书部署兼容函数（`stageSiteCertFiles`、`applySiteCertFiles`、`backupSiteCert`、`restoreSiteCert`、`testWebServerConfig`、`reloadWebServer`、`afterWebServerInstalled`、`applyWebServerSwitch`）；新增 7 条：`GET/POST /api/sites/:id/settings`、`GET/POST /api/sites/:id/proxy-rules`、`GET /api/sites/:id/versions`、`GET /api/sites/:id/versions/:vid`、`POST /api/sites/:id/versions/restore`。
- 兼容策略：`POST /api/sites` 与 `POST /api/sites/:id` 接受 `settings`、`default_site`、`expires_at`、`proxy_rules`；旧 `rewrite` 仍可用并同步为 prefix 规则；`sites.domains` / `sites.rewrite` / `sites.proxy_opts` 列继续作为兼容镜像维护（DNS / SSL 模块仍读它们）。
- 迁移 v12 `site-model`：建 `site_domains(id, site_id, host, port, is_primary, created, UNIQUE(site_id,host,port))`、`proxy_rules(id, site_id, path, match_type, target, opts, enabled, sort, created, updated)`、`site_versions(id, site_id, ts, action, snapshot, conf, user, created)`；`sites` 经 `addColumnIfMissing` 加 `settings TEXT NOT NULL DEFAULT '{}'`、`default_site INTEGER DEFAULT 0`、`expires_at INTEGER DEFAULT 0`；`sites::backfillSiteModel()` 回填既有 `domains`（小写规范化）与 `rewrite` 并各写一条 `migrate` 快照，幂等。
- 版本快照：建站（`create`）、更新（`update`）、保存设置（`settings`）、保存代理规则（`proxy`）、恢复（`restore`）各写一条 `site_versions`，每站保留最新 50 条；原文件历史（`/api/sites/:id/config/history|revision|restore`）保持不变，两者并存。
- 已知限制：`proxy_rules` 校验拒绝路径/目标中的 `{ } ;`（正则量词 `{2}` 暂不可用）；`default_site` 与 `settings` 除 `index_files` / `http2` 外均只存储未参与渲染；`access_log` / `error_log` 开关尚未接入渲染。
- 测试：`tests/panel.cpp` 新增 `PanelSites.*` 6 项；`tests/panel_smoke.sh` 新增 9 项（合计 116/116）。
- cnb 实机：`/usr/local/bin/wushang-agent` 已替换为本次构建（旧二进制 `/root/wushang-agent.before-p7b`、旧库 `/root/panel.db.before-p7b`）；live 面板以 `/var/lib/wushang/panel`、端口 8888 运行，验证期间用 `printf 'pw\npw\n' | wushang-agent reset-password --data-dir /var/lib/wushang/panel` 重置过密码，临时站点 `p7bmodel` 已删除；OpenResty 站点目录现存 `covered.conf`、`p7test.conf`、`p7test2.conf`。

## 3.9.2 P7b 第 2 步：站点设置全集接入渲染（2026-12-18）

- `settings.{hpp,cpp}`：
  - 新增 `basic_auth`（`enabled` / `realm` / `users[{user,hash}]`）。密码只以哈希存储：`hashBasicAuthPassword()` 产出 `{SHA}` + base64(sha1)；`validHtpasswdHash()` 接受 `{SHA}`+base64、`$apr1$`/`$1$`/`$2y$`/`$5$`/`$6$` 与 13 字符 crypt，拒绝含 `:`、空白、引号、花括号等非法字符（`{SHA}` 前缀走单独分支，避免被通用规则误杀）。
  - `publicSettings()` 供接口输出：Basic Auth 只回 `user` + `set:true`，永不回哈希；`siteJson`、`GET /api/sites/:id/settings`、版本快照 `GET /api/sites/:id/versions/:vid` 全部走脱敏。
  - `mergeBasicAuth()`：回传的用户若不带密码则保留库中已有哈希（读-改-写往返不会清空密码）；新增用户缺密码与已有用户缺密码返回不同文案。
  - **修复**：`mergeSettings()` 原对嵌套对象整体替换，只 patch `gzip.level` 会把 `gzip.enabled` 静默重置为默认关闭；现对 `static_cache` / `gzip` / `brotli` / `hotlink` / `ip_rules` / `rate_limit` / `bandwidth_limit` / `http3` 逐键合并（`basic_auth` 走专用合并）。
- `web.{hpp,cpp}`：新增 `WebCaps`（gzip / brotli / http2Directive / http3 / authBasic / access / referer / limitReq）、纯函数 `capsFromOutput()`（解析 `nginx -V`）、`detectWebCaps()`、`htpasswdDir()` / `htpasswdFile()`（`<prefix>/[nginx/]conf/wushang/htpasswd/<site>.htpasswd`）。判定依据：`--without-http_*_module` 的缺席、参数含 `brotli`、`--with-http_v3_module` 且版本 ≥ 1.25.0、`http2 on;` 需版本 ≥ 1.25.1。
- `render.{hpp,cpp}`（整体重写，新增 `renderConf(s, ws, caps)` 重载、`htpasswdContent()`、`basicAuthEnabled()`；`applySite` 负责写/删 htpasswd 文件）已接入的设置项：
  - 默认站点 `default_server`；运行目录（`root` + `run_dir`）；默认首页 `index`；目录浏览 `autoindex on`；禁止路径 `location ^~ <p> { deny all; }`。
  - 自定义错误页：仅当目标文件真实存在才写 `error_page`，否则写 `# skipped:` 注释（避免 nginx 内部重定向死循环 500）。
  - 静态缓存 `expires`；Gzip / Brotli；重定向 `location = <from> { return <code> <to>; }`；伪静态 server 级 `rewrite ... last`。
  - 防盗链 `valid_referers` + `if ($invalid_referer) return 403`；IP 黑白名单（allow 优先，非空 allow 后追加 `deny all`）；频率限制（http 级 `limit_req_zone`，zone 名 `wushang_s<id>_rate`）；带宽限制 `limit_rate`；自定义响应头 `add_header k "v" always;`。
  - HTTP/2（按能力选 `http2 on;` 或 `listen 443 ssl http2`）；HTTP/3（`listen <port> quic;` + `http3 on;` + Alt-Svc）。
  - 访问/错误日志开关（`access_log off;` / `error_log /dev/null crit;`）；到期停用（`expires_at` 已过期且 `expire_action=stop` → 只回 503 的 server 块，保留端口监听）；Basic Auth（`auth_basic` + `auth_basic_user_file`）。
  - 所有值渲染前二次校验（`onlyChars` 等），无法支持的项写 `# skipped: <项> (<原因>)` 注释而不盲目输出。
- **实机验证中发现并修复的两个真实缺陷**：① 防盗链与静态缓存共用一个正则 location，导致 js/css 被套上防盗链（无 Referer 的 `.css` 返回 403）；② 拆成两块后防盗链扩展名（png/jpg）丢了 `expires`。最终按扩展名拆成三个互不相交的块：hotlink+cache / hotlink-only / cache-only。
- 测试：`tests/panel.cpp` 的 `PanelSites.*` 由 6 项增至 11 项（新增 `BasicAuthStoresOnlyHashes`、`RenderCoversEverySetting`、`RenderSkipsUnsupportedDirectives`、`RenderStopsExpiredSites`、`WebCapsFromConfigureOutput`，并为嵌套合并补回归断言）；`tests/panel_smoke.sh` 新增「站点设置校验」段 12 项（仅在已装 Web 服务器时执行，全部在校验阶段失败、不创建站点），合计 128/128。
- cnb 实机：独立实例（端口 18996，避开 18997 `probe-panel` / 18998 `asset-panel` / 18999 冒烟）跑 73 项行为断言全过；验证站点无证书，故 HTTP/2、HTTP/3 仅验证「能力缺失时不输出」与能力接口返回值。**live 面板（`/var/lib/wushang/panel:8888`）仍运行 P7b 第 1 步二进制，尚未替换**（旧备份 `/root/wushang-agent.before-p7b`、`/root/panel.db.before-p7b` 仍在）。
- 已知限制：到期停用仅在配置重新渲染时生效，无定时扫描器（计划任务 P14）；`error_page` 仅在目标文件存在时输出；`static_cache` / `hotlink` 仅对静态站点生效；反向代理站点无 `root` 时错误页写跳过注释；IP 黑白名单本次只验证了渲染文本，未做行为验证。

## 3.10 仍未完成

- 已知问题 #13 / #14：见 `PLAN.md` 第三节（#1–#7、#12 在 P1/P3/P4 修复，#8–#11 在 P5 修复）。
- 四家 DNS 真实凭据与授权测试域名仍未提供：真实域名自动发现、真实 DNS-01 验证、真实成功签发、主域名/泛域名同名 TXT 共存、续期闭环均未实机验证（当前只验证到 staging CA 的失败路径与固定版本安装）。
- 真实服务商下的解析记录写入、DDNS 更新、故障切换切换均只用模拟 API 与本地探测验证；失败通知目前只写入 `logs/notifications.log`，SMTP / Webhook 告警渠道在 P13 实现后接入。
- 域名同步、证书、DDNS、故障切换、证书中心的前端界面已在 P2 完成（见 3.7.1），但**浏览器端到端回归尚未执行**。
- 已安装 Web 服务器环境下的真实站点部署已用**手动上传证书**补验（见 3.9）；ACME 自动签发后的真实部署仍受上一条限制。
- Web 服务器版本管理的**卸载路径**仍复用软件商店的 `rm -rf` 实现，未做实机验证；`nginx -V` 编译参数解析已处理引号，但未针对旧版本输出做回归。
- systemd timer 兜底（`dnsRenewalInstall`）与 `renew.request` 触发路径未在 hs 上实机验证。
- 安全（防火墙/SSH/Fail2Ban）、WAF、软件商店、Docker 等页面的写入类操作仅按处理器源码对接，未做端到端写入测试；cnb 上未安装 ufw / fail2ban（OpenResty 已安装），相关页面应显示未安装提示。
- `.cnb.yml` 的 install-deps 已补 `libargon2-dev`；其余 CI/安装脚本工作属于 P16。
- `packaging/install.sh` 的面板模式分支（`mode=panel`）与 `update.sh panel-upgrade` 已存在（现状与缺口见 3.13 的 P16 行），但未在五种目标系统验收；cnb 为容器（无 systemd），`install.sh` 无法在其上运行。
- P7 剩余（站点类型 / 站点设置 / 反向代理）与 P8–P17 的现有能力与缺口盘点见 3.11–3.13；只读权限覆盖与审计查询接口的缺口见 3.14。
- P7b 第 2 步遗留（详见 3.9.2 末）：到期停用无定时扫描器（P14）、IP 黑白名单与 HTTP/2、HTTP/3 未做行为层实机验证、`static_cache` / `hotlink` 仅作用于静态站点、站点设置前端页面未做。



## 3.11 P7 剩余：站点能力基线与待建清单（2026-12-18）

> 代码基线以 `src/panel/api_sites.cpp`（57.6 KB）、`src/panel/api_webserver.cpp`、`src/panel/webserver/manager.*` 的实际内容为准。本节是 P7b 的起点盘点，目的是不重复开发已有能力。（注：3.8 为历史空缺编号。）
>
> **更新（2026-12-18）**：P7b 第 1 步已完成，站点模型/渲染/代理规则/设置项/WAF 已迁入 `src/panel/sites/`（`api_sites.cpp` 32.1 KB），迁移 v12 已落地（`schemaVersion()=12`），详见 3.9.1；以下基线保留作历史盘点。

### 现有数据模型

- `sites` 表由 `src/panel/store.cpp::initSchema()`（v1 基线）创建，v9 迁移用 `addColumnIfMissing` 追加 `cert_locked`、`cert_id`。
- 列：`id / name(UNIQUE) / type / domains(JSON) / root / proxy_target / proxy_opts(JSON) / rewrite(JSON) / ssl / ssl_mode / force_https / rewrite_rules(原文) / waf / remark / enabled / custom_config / custom_conf / created`。
- 没有 `site_domains`、`proxy_rules`、`site_versions` 逻辑表；多域名与多端口目前挤在 `domains` JSON（`host:port` 形式，`normalizeDomain()` 校验，通配符只允许前缀 `*.`）。

### 现有接口

- `registerSiteRoutes()`（`api_sites.cpp` 1495–1518，共 21 条）：
  - Web 服务器：`GET /api/webserver`（`webInfo`）、`POST /api/webserver/action`（`webAction`）、`GET/POST /api/webserver/config`（`webConfigGet` / `webConfigSet`），均支持 `id`。
  - 站点：`GET/POST /api/sites`、`GET/POST /api/sites/:id`、`POST /api/sites/:id/action`（enable / disable / reload / clear_log / delete）、`GET/POST /api/sites/:id/config`、`GET /api/sites/:id/logs`、`GET /api/sites/:id/stats`、`GET/POST /api/sites/:id/ssl`。
  - WAF：`GET /api/waf`、`POST /api/waf/settings`、`POST /api/waf/ips`、`DELETE /api/waf/ips/:id`、`GET /api/waf/logs`、`POST /api/waf/logs/clear`。
- `registerWebServerRoutes()`（`api_webserver.cpp` 604–618，共 15 条）：版本 / 状态 / 模块 / 安装 / 切换 / 回滚 / 删除版本 / 自启 / 配置测试 / 主配置历史与恢复，以及 `GET /api/sites/:id/config/history|revision`、`POST /api/sites/:id/config/restore`。

### 已有站点能力（勿重复实现）

- 类型只有 `static` 与 `proxy`（`fillFromBody()` 强制 `check(t == "static" || t == "proxy")`）。
- 渲染 `renderConf()`：单 server 块；`listen 80` 加域名中出现的额外端口；SSL 时额外生成 80 跳转 server、`listen 443 ssl; http2 on;`、固定 TLS 参数与 HSTS；固定 `client_max_body_size 64m`；access/error 日志写到 `/www/wwwlogs/<name>.log` 与 `<name>.error.log`；WAF 仅 OpenResty 追加 `access_by_lua_file <wafDir>/waf.lua`。
- 静态站点：固定 `index index.html index.htm;`、`try_files $uri $uri/ =404;`、`location ~ /\.ht { deny all; }`；建站时自动写默认 `index.html`。
- 反向代理：`proxy_opts` 只支持 `websocket`、`send_host`（默认 `$http_host`）、`timeout`（1–3600，默认 60）、`buffering`、`headers[{k,v}]`；`rewrite[{from,to}]` 逐条生成 `location ^~ <from> { proxy_pass <target><to>; }`；固定 `proxy_connect_timeout 30s`；固定 `X-Real-IP` / `X-Forwarded-For` / `X-Forwarded-Proto`。
- 写入骨架 `applySite()`：写文件 → `nginx -t` → 失败回滚旧文件（无旧文件则删除）→ `reloadWeb()`；`custom_config=1` 时直接落 `custom_conf`，不渲染。
- 历史：`recordSiteHistory(ws, name, note)` 在 create / update / save 记录，restore 由 `api_webserver.cpp` 记录。
- 其它：站点重命名会同步迁移 `certsDir()/<name>`；删除站点会 `rm -rf` 该证书目录；建站联动 DNS（`create_dns` + `dns_ip`）已在 P6 接入。

### 待建（对应 PLAN.md P7 剩余三项）

1. 站点类型：静态 / 反向代理 / Node.js / Python / Java / Go / .NET / 其他项目。后六类建议与 P8 共用 `projects` 表与 systemd 单元，站点只保存「项目 + 域名 + 反向代理」关联，不要在 `sites.type` 里复制进程管理逻辑。
2. 站点设置全集：多域名多端口（建议拆 `site_domains`）、默认站点（`default_server`）、根目录与运行目录、默认首页、自定义错误页、静态资源缓存、Gzip / Brotli（按实际模块能力）、重定向、URL 重写与伪静态、目录访问限制、Basic Auth、防盗链、IP 黑白名单、访问频率与带宽限制、自定义响应头、HTTPS 强制跳转、HTTP/2 与 HTTP/3（先检测编译参数与 quic 能力，不得无条件写）、站点到期与到期停用、访问与错误日志、流量 / 请求量 / 状态码 / 访问 IP 统计、网站备份与恢复、配置导入导出与历史版本、DNS 联动、SSL 自动匹配（已有 `ssl::deployToSites`）、WAF 独立开关。
3. 反向代理高级能力：多路径多目标（`proxy_rules`）、WebSocket / SSE、请求头与响应头、Host 与真实 IP 转发、上游 HTTPS 证书校验与上游 SNI、超时时间、请求体大小、缓存、响应内容替换、多后端负载均衡（权重 / 连接限制 / 失败重试）、代理日志、配置预览与回滚（预览可复用 `nginx -t` 与历史机制）。

### 实现约束与建议

- 不要继续把新逻辑堆进 57.6 KB 的 `api_sites.cpp`；按计划第十四章拆 `src/panel/sites/`（模型 / 渲染 / 代理规则 / 设置项），`api_sites.cpp` 只保留路由与兼容层。
- 新增列必须走 `core/migrations.cpp` 的 `addColumnIfMissing`；`schemaVersion()` 当前为 11，下一个迁移建议 v12（v9 教训：不能用原始建表 SQL 覆盖既有表）。
- 所有写配置的操作沿用 `applySite()` 的「写 → `nginx -t` → 失败回滚 → 重载」骨架，成功后调用 `recordSiteHistory()`。
- 渲染必须区分能力：OpenResty 与 Nginx 的指令差异（`http2 on;` 与 `listen 443 ssl http2;`、Brotli、HTTP/3、stream 模块）要先检测再输出，否则 `nginx -t` 失败会回滚整次保存。
- 建议以「设置 JSON + 渲染片段」增量落地：先后端与单测 / 冒烟，再改 `SitesView.vue`（现有抽屉页签：基本设置 / 配置文件 / 日志 / 统计 / SSL）。
- 验证方式：先确认当天测试机已安装并启动 OpenResty，再 `POST /api/sites` 后用 `curl -H 'Host: <域名>'` 实机验证；新增接口先补 `tests/panel.cpp` 单测与 `tests/panel_smoke.sh` 用例（当前 107 项）。

## 3.12 P8 基线：已有 Node 项目能力与缺口（2026-12-18）

- 已有（`src/panel/api_software.cpp`）：`node_projects` 表（`store.cpp` v1 基线）、`GET /api/node/versions`、`POST /api/node/default`、`GET/POST /api/node/projects`、`POST /api/node/projects/:id/action`（start / stop / restart / update / delete / logs）。
- 实现方式：`writeNodeUnit()` 写 `/etc/systemd/system/wushang-node-<name>.service`（`Type=simple`、`Restart=always`、`WorkingDirectory`、`ExecStart=/bin/sh -c "exec <command>"`、`Environment=PATH=<nodeBin>:...`、`PORT`、自定义 env），`systemctl daemon-reload` 后 `enable --now`；日志用 `journalctl -u <unit> -n 150`。
- 缺口：Python / Java / Go / .NET 运行环境与项目；通用 `projects` + `runtime_versions` 表（需迁移保留 `node_projects` 数据）；独立低权限运行用户；CPU / 内存用量、实时日志、日志清理；监听端口检测；依赖安装；异常退出重启策略可配；与站点 / 反向代理 / 域名 / SSL 自动部署联动；无 systemd 环境的降级路径（当前强依赖 systemctl）。
- 注意：Node 项目创建未加任务锁，也不经过持久化任务系统；P8 改造时应接入 `tasks`（例如锁 `project:<name>`），避免与 `software:<id>` 之外的项目操作并发。

## 3.13 后续阶段（P9–P17）现有入口与缺口索引

> 本节只做定位，能力细节需按文件实际内容复核；勾选状态以 `PLAN.md` 为准。

| 阶段 | 现有后端入口 | 已知缺口（摘要） |
|---|---|---|
| P9 文件 / 终端 | `src/panel/api_files.cpp`（25 条：列表、读写、创建、重命名、删除、复制、移动、chmod、压缩解压、上传、下载、搜索、回收站；另含 `/api/cron*` 7 条）、`src/panel/api_terminal.cpp` + `app/panel_main.cpp`（`/ws/terminal` 分发） | 分片上传与断点续传、大文件流式、远程 URL 下载、差异对比、Monaco 高级能力、压缩包越界与符号链接防护、xterm 多标签 / 全屏 / 收藏 / 心跳等（按 PLAN P9 清单） |
| P10 Docker / 软件商店 / Redis | `src/panel/api_docker.cpp`（15 条：概览、容器列表 / 创建 / 动作 / 日志 / inspect、stats、镜像列表 / 拉取 / 删除、网络、数据卷、compose 列表与动作）、`src/panel/api_software.cpp`（`/api/software` 列表 / 版本 / 安装 / 动作 / 卸载 / 切换 Web 服务器） | 容器终端、镜像导入导出与标签、卷备份恢复、Compose 在线编辑、镜像仓库与凭据、应用模板、清理预览；软件目录需改为受控目录；**Redis 无专属接口** |
| P11 安全 / WAF | `src/panel/api_security.cpp`（12 条：overview、firewall get / rule / delete / toggle / default、ssh get / set、ssh-logins、scan、fail2ban get / action）、`api_sites.cpp` 的 `/api/waf*` 6 条（OpenResty Lua） | 防火墙批量导入导出、风险检查与定时回滚、SSH 密钥管理与回滚、Fail2Ban jail / 白名单 / 手动封禁、WAF 规则与版本管理、统计与误报放行；cnb 未装 ufw / fail2ban，写入类操作未端到端验证 |
| P12 防篡改 / 异常检测 | 无专属模块 | `file_baselines` 等表未建；inotify 监控、定期核对、恢复与告警均未实现 |
| P13 监控 / 日志 / 告警 | `src/panel/monitor.cpp`、`/api/monitor/history`、`/api/monitor/processes`、`/api/monitor/kill`、`/api/monitor/network`、`/api/logs*` 4 条（文件型日志分组）、`/api/mail*` 3 条（SMTP） | 时间范围与聚合、保留周期、CSV 导出、阈值告警；网站 / Docker 维度监控；告警目前只写 `logs/notifications.log` 与 `logs/ssl-alerts.log`，无 Webhook、无规则 / 去重 / 静默、无 `/api/notifications` |
| P14 计划任务 / 备份 | `/api/cron*`（在 `api_files.cpp`）、`/api/backup*` 5 条（面板库备份） | 任务类型扩展（网站 / 目录 / Redis / 数据卷 / 日志切割 / 可用性检查 / SSL / DNS 同步）、Cron 表达式、超时、失败重试、防重复；备份目标（本地 / S3 / OSS / COS / OBS / R2）、压缩加密、完整性校验、恢复预览与回滚 |
| P15 设置 / 账号 / 服务 | `/api/users*` 5 条、`/api/settings` GET / POST、`/api/services*` 3 条（`managedService()` 排除 php / mysql / mariadb / postgres / mssql / sqlserver / percona / ftp） | 设置项补全（菜单 / 主题 / 默认目录 / 时区 / 保留时间等）、服务详情与失败诊断、只读权限覆盖（见 3.14） |
| P16 安装升级 | `packaging/install.sh`（`mode=panel` 分支：装 `wushang-panel.service`、启用 `wushang-update.timer`、`wushang-agent health`、打印 `info` 与 `/var/lib/wushang/panel/data/initial-password.txt`）、`packaging/update.sh panel-upgrade`（health 检查、备份 `panel.db` / WAL / 面板证书、失败回滚）、`packaging/wushang-panel.service` | 未做磁盘 / 端口 / 依赖预检；未建计划默认目录（`/www/wwwroot`、`/www/wwwlogs`、`/www/server`、`/www/backup`、`/var/log/wushang`）；卸载无「完整清理」选项；`install.sh` 强依赖 systemd（`[ -d /run/systemd/system ]`），cnb 容器无法运行；五种目标系统未验收 |
| P17 文档 / 发布 | `docs/dns-automation.md`、`docs/linux-validation.md`、`docs/openwrt-validation.md` | 安装文档、使用文档、恢复文档、测试报告、功能对照复核 |

## 3.14 权限与审计现状（P13 / P15 必补）

- 只读拒绝清单在 `src/panel/auth/auth.cpp::readonlyDenied()`，按前缀匹配：`/api/files`、`/api/backup`、`/api/backups`、`/api/terminal`、`/ws/terminal`、`/api/dns/accounts`、`/api/certificates/download`、`/api/keys`、`/api/recovery`。
- 与计划 13.3 的差距：`/api/logs*`、`/api/settings`（配置读取）、`/api/waf/logs`、`/api/sites/:id/logs`、`/api/docker/containers/:id/logs` 等未纳入；WebSocket 目前只拦 `/ws/terminal`，计划中的 `/ws/tasks`、`/ws/logs`、`/ws/monitor` 尚未实现，也未纳入策略。
- 新增敏感接口时必须同步扩展该清单，并在冒烟测试补只读 403 用例（现有 4 项）。
- 审计：`src/panel/core/audit.cpp` 写入 `audit_logs(t,user,ip,action,target,result,detail)`（`detail` 经 `redactSecrets()`），但**没有任何查询接口**（全仓库无 `FROM audit_logs`）；`/api/logs` 是文件型日志分组，不含审计。P13 / P15 需新增 `/api/audit`（筛选、分页、导出）并接入日志中心。
- 设置脱敏：`api_core.cpp::settingsGet()` 依赖 `allSettings()` 对敏感键置空并暴露 `*_set` 标记；后续新增敏感设置（备份目标密钥、Webhook 密钥、对象存储凭据等）必须加入该清单。

## 4. 现状盘点（静态审查结论，P1 后更新）

- 后端 `src/panel` 仍有多个大单文件（`api_dns.cpp` 55.7 KB、`api_sites.cpp` 32.1 KB（P7b 第 1 步已从 57.6 KB 拆出 `src/panel/sites/`）、`api_software.cpp` 27.5 KB、`api_core.cpp` 25.4 KB、`api_dns_auto.cpp` 24.5 KB、`api_files.cpp` 24 KB），后续按计划第十四章逐步拆分。
- 前端 `panel-web` 已完成 Vue 3 + TypeScript 重构并内嵌二进制；`src/api/modules.ts` 是前端唯一的后端接口映射，后端新增/变更接口时需同步更新该文件与对应视图。
- 数据库已有版本化迁移（`schemaVersion()` = 12）；DNS 凭据已加密存储；域名同步结果落库 `dns_zones`；证书版本、部署绑定与续期记录落库；站点多域名/代理规则/版本快照落库 `site_domains` / `proxy_rules` / `site_versions`。
- 任务系统已持久化并支持重启恢复。
- 面板已可直接运行启动；`packaging/install.sh` 已有面板模式分支，但安装 / 升级 / 卸载的完整验收属于 P16（见 3.13）。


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
| 8 | `src/panel/api_dns.cpp` `dnsAccountAdd()` | 已修复（P5，同步后 `planAutoIssue` 创建独立签发任务） |
| 9 | `src/panel/api_dns.cpp` `applyToMatchingSites()` 后缀匹配 | 已修复（P5，`ssl::deployToSites` 全域名覆盖 + 单标签通配符 + 锁定跳过） |
| 10 | `src/panel/api_sites.cpp` `applySiteCertFiles()` 文件复制 | 已修复（P5，staging + 配置测试 + 重载 + 失败回滚） |
| 11 | `src/panel/api_dns.cpp` `buildIssueScript()` `--force` | 已修复（P5，正常路径不再 `--force`） |
| 12 | `src/panel/api_common.cpp` 任务实现 |
| 13 | `packaging/install.sh`、`packaging/update.sh` |
| 14 | `packaging/wushang-agent.service` |
| 15 | `CMakeLists.txt` 面板条件与 `src/app/main.cpp` 入口条件 |

## 6. 下一个阶段

P7a（Web 服务器版本管理、运行状态、配置历史与恢复）与对应的前端升级已完成并推送（`d2a79c2`）。**P7b 第 1 步（站点模型拆分与迁移 v12，`cecfc93`）与第 2 步（站点设置全集接入渲染，`c8fda29`）均已完成并实机验证**（见 3.9.1 / 3.9.2）。下一步：**P7b 第 3 步：反向代理高级能力**（`proxy_rules` 之上补 WebSocket / SSE、请求头与响应头、Host 与真实 IP、上游 HTTPS 证书校验与 SNI、超时与请求体大小、缓存、upstream 负载均衡、代理日志），随后是站点类型扩展与 `SitesView.vue` 前端页签。P2 浏览器端到端回归与 P5/P6 的真实凭据验收等待外部条件。

### P7b 执行顺序（每步单独编译、测试、更新文档、提交）

1. ~~站点模型拆分与迁移 v12：新增 `src/panel/sites/`（模型 / 渲染 / 代理规则 / 设置项），`api_sites.cpp` 退化为路由与兼容层；补 `site_domains`、`proxy_rules`、`site_versions` 逻辑表，`sites` 新增列一律用 `addColumnIfMissing`，保持 `/api/sites*` 现有字段兼容。~~ **已完成（`cecfc93`，见 3.9.1）**
2. ~~站点设置全集（后端先行）：默认站点、默认首页、错误页、静态缓存、Gzip / Brotli、重定向、伪静态、目录访问限制、Basic Auth、防盗链、IP 黑白名单、限速与带宽、自定义响应头、HTTPS 强制跳转、HTTP/2 与 HTTP/3（先检测能力再输出）、到期时间与到期停用；每项补单测与冒烟用例，并在 cnb 用 `curl -H 'Host: <域名>'` 实机验证。~~ **已完成（`c8fda29`，见 3.9.2；HTTPS 强制跳转随证书部署走，本步未单独渲染）**
3. 反向代理高级能力：多路径多目标（`proxy_rules`）、WebSocket / SSE、请求头与响应头、Host 与真实 IP、上游 HTTPS 证书校验与 SNI、超时与请求体大小、缓存、响应内容替换、upstream 负载均衡（权重 / 连接限制 / 失败重试）、代理日志、配置预览与回滚（复用 `nginx -t` 与历史机制）。
4. 站点类型扩展：与 P8 共用项目模型，先落地 Node.js 关联与「其他项目（自定义二进制）」，再逐步接入 Python / Java / Go / .NET（Node 现状见 3.12）。
5. 前端：`SitesView.vue` 抽屉按新增能力扩展页签（现有：基本设置 / 配置文件 / 日志 / 统计 / SSL），`panel-web/src/api/modules.ts` 同步类型；本地 `npm run build` 后把 `dist` 同步到 cnb 重新内嵌。
6. 收尾：`PLAN.md` 勾选 P7 剩余三项 → 更新本文件 → `git add` 仅本次文件 → 提交 → `git push origin feat/server-panel` → `git rev-list --left-right --count origin/feat/server-panel...HEAD` 核验 `0 0`。

### 等待外部条件

- P2 与 P7 新页面的浏览器端到端回归（计划 17.4）尚未执行。
- 四家 DNS 真实凭据与授权测试域名未提供：真实域名自动发现、DNS-01、真实成功签发、主域名 / 泛域名同名 TXT 共存、续期闭环、真实服务商下的记录写入 / DDNS / 故障切换仍未实机验证。
- P16 安装、升级和卸载验收需要运行 systemd 的目标系统。先检查当天测试机的 `/run/systemd/system`，容器未运行 systemd 时另选符合要求的环境。

### 后续阶段

P8 多语言项目 → P9 文件与终端增强 → P10 Docker / 软件商店 / Redis → P11 安全与 WAF → P12 防篡改与安全基线 → P13 监控日志告警 → P14 计划任务与备份 → P15 设置与账号 → P16 安装升级 → P17 文档与发布；各阶段现有后端入口与已知缺口见 3.13，权限与审计缺口见 3.14。

## 6.1 协作提醒

同一工作区存在并行改动（安装/升级脚本、`health` 命令、WebSocket 来源校验、工具目录限制、`panel-web` 脚手架）。提交时只 `git add` 自己负责的文件，避免把对方未完成的改动一并提交；混合文件需先确认整树可编译且测试通过。



## 7. 约束提醒

- 不提交真实账号、DNS 密钥、证书私钥、密码和测试服务器数据。
- 不下载、安装或使用 PHP。
- 未经授权不在生产服务器执行破坏性测试、切换 DNS 或覆盖现有证书。
- 宝塔参考页面含真实服务器数据与第三方资源，不得打包进产品。

## 8. 恢复工作指引（re-grounding）

### 8.1 代码地图

| 领域 | 文件 |
|---|---|
| 入口 / CLI / 启动 | `src/panel/app/panel_main.cpp`、`app/bootstrap.cpp`、`app/cli.cpp`、`app/web_assets.hpp` |
| 认证与权限 | `src/panel/auth/auth.cpp`（11 条路由、`readonlyDenied`、`networkGuard`） |
| 核心 | `src/panel/core/{crypto,migrations,audit,selfcert}.cpp`、`src/panel/store.cpp`（v1 基线表）、`src/panel/util.cpp`、`src/panel/http.cpp` |
| 任务 | `src/panel/tasks/tasks.{hpp,cpp}` |
| DNS | `src/panel/dns/{provider,credentials,sync,catalog,records,automation}.{hpp,cpp}`、`api_dns.cpp`、`api_dns_auto.cpp` |
| SSL | `src/panel/ssl/{cert,issue}.{hpp,cpp}` |
| Web 服务器 | `src/panel/webserver/manager.{hpp,cpp}`、`api_webserver.cpp` |
| 站点 / WAF | `src/panel/sites/{web,settings,proxy,model,render,waf}.{hpp,cpp}`（站点模型、渲染、代理规则、设置项、WAF）；`src/panel/api_sites.cpp`（路由与证书部署兼容层） |
| 软件 / Node / 服务 / 任务路由 | `src/panel/api_software.cpp` |
| 文件 / 计划任务 | `src/panel/api_files.cpp` |
| 安全 | `src/panel/api_security.cpp` |
| Docker | `src/panel/api_docker.cpp` |
| 监控 / 设置 / 账号 / 备份 / 日志 | `src/panel/monitor.cpp`、`api_core.cpp` |
| 终端 | `src/panel/api_terminal.cpp`（`/ws/terminal` 在 `panel_main.cpp` 分发） |
| 前端 | `panel-web/src/{api,views,components,stores,router,layouts}` |
| 测试 | `tests/panel.cpp`（单测）、`tests/panel_smoke.sh`（接口冒烟） |
| 文档 | `PLAN.md`、`HANDOFF.md`、`docs/` |

路由规模：`r.add("` 共 206 条，分布为 `api_dns` 38、`api_sites` 28、`api_core` 28、`api_files` 25、`api_software` 20、`api_docker` 15、`api_webserver` 15、`api_dns_auto` 14、`api_security` 12、`auth` 11。

### 8.2 编译与测试

在 Windows PowerShell 运行 `& 'E:\code\Go\wmymachine\cnbws.exe' -repo runner_action/wushang-agent` 获取 SSH 命令。测试机每日重置，按第 2 节查询或开机、同步并构建。涉及网站或证书部署时，先确认当天机器上的 Web 服务器、站点、证书和端口状态。

### 8.3 Git 流程

- 分支 `feat/server-panel`；远端 `origin`（GitHub）与 `cnb`；代理配置见第 1 节。
- 提交前：`git status --porcelain=v1 --untracked-files=all` 确认只含本次文件（工作区曾有并行改动，只 `git add` 自己负责的文件）。
- 推送：`git push origin feat/server-panel`；PowerShell 5.1 会把 git 的 stderr 当成错误，判定结果用 `git rev-list --left-right --count origin/feat/server-panel...HEAD`（`0 0` 表示已同步）。
- 当前 HEAD：P7b 第 2 步 `c8fda29`，前序 `cecfc93`（P7b 第 1 步）、`a61581e`（并行改动）、`d2a79c2`（P7a）、`5df6877`（P2 前端）；检查点标签见第 1 节。

### 8.4 常见坑

- `Json::at(0)` 会匹配 `at(const char*)` 并传入空指针，运行时报 `basic_string: construction from null`；取数组元素用 `.arr()[i]`。
- 渲染或模型改动需保持 `/api/sites*` 旧字段（`domains`、`rewrite`、`proxy_opts`、`ssl`、`rewrite_rules` 等）兼容，DNS/SSL 模块仍直接读 `sites.domains` / `sites.rewrite` 列。

- 本地 Windows 为 PowerShell 5.1：不可用 `&&` / `||`，单引号是字面量，Bash 工具不可用；多行内容用单引号 here-string。
- 测试端口固定 18999（冒烟）/ 18998，实机验证用 18996，不得占用默认 8888；修改含中文的脚本用 Write/Edit 工具而非 PowerShell `Set-Content`（会破坏 UTF-8），上传 cnb 后用 `sed -i 's/\r$//'` 去 CRLF。
- 容器无 systemd：涉及 systemctl 的路径先判断 `/run/systemd/system`（P7a 已按此处理）。
- Debian 13 无 `libpcre3-dev` 候选，编译 Nginx / OpenResty 依赖 `libpcre2-dev`。
- 迁移必须用 `addColumnIfMissing`；v9 曾因用原始建表 SQL 覆盖 v5 表导致迁移事务回滚。
- 配置恢复接口的 `ts` 同时接受数字与字符串（前端传数字）。
- 不提交真实账号、DNS 密钥、证书私钥、密码与测试服务器数据；宝塔参考页面不得打包进产品。
