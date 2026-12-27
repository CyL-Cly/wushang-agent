# DNS 解析、DDNS、解析监控与故障切换

[面板使用指南](linux-panel.md) · [项目首页](../README.md)

无伤 Linux 服务器管理面板支持 DNS 解析记录管理、批量操作、DDNS、解析健康检查与主备故障切换。所有操作都通过统一的 DNS 服务商适配层（Cloudflare、阿里云、腾讯云、华为云、旧版 DNSPod 与 GoDaddy）完成。

## 1. 解析记录管理

接口前缀为 `/api/dns/records`，所有请求都需要管理员会话。只读账号无法访问 DNS 管理接口。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/dns/records?zone_id=&type=&line=&q=&refresh=1` | 列出记录（默认读本地缓存；首次未同步且服务商支持记录管理时自动拉取一次；`refresh=1` 强制刷新缓存；`cache_only=1` 仅读本地缓存） |
| POST | `/api/dns/records/sync` | 立即从服务商同步记录到本地缓存 |
| POST | `/api/dns/records` | 新增记录，`dry_run=true` 时只预览并返回冲突 |
| POST | `/api/dns/records/:id` | 修改记录，支持 `dry_run` 与 `old_value`（用于保留服务商记录集中的其他值） |
| DELETE | `/api/dns/records/:id?zone_id=&value=` | 删除记录；华为云多值记录集只删除指定值 |
| POST | `/api/dns/records/batch` | 批量 `add` / `update` / `delete`，逐条返回结果，支持 `dry_run` |
| POST | `/api/dns/records/import` | 导入记录数组，支持 `dry_run` |
| GET | `/api/dns/records/export?zone_id=` | 导出记录（JSON） |
| GET | `/api/dns/records/history?zone_id=` | 变更历史（新增、修改、删除、替换 IP） |
| POST | `/api/dns/records/check` | 解析结果检测（`{"domain":"www.example.com","type":"A"}`） |
| POST | `/api/dns/records/replace-ip` | 批量替换 A / AAAA 记录中的服务器 IP，支持 `dry_run` 预览 |

- 支持的记录类型：A、AAAA、CNAME、MX、TXT、NS、SRV、CAA；支持 TTL、优先级、线路、权重与 Cloudflare 代理状态。服务商不支持的字段会通过 `unsupported_fields` 明确返回并在前端禁用且不提交。
- Cloudflare Auto TTL（`ttl = 1`）支持直接保存与编辑；开启代理时强制使用自动 TTL。
- 多值记录集（华为云、GoDaddy）会通过 `values_json` 完整缓存在本地数据库，前端逐条展开以便单独编辑或删除，导出时也保留全部记录值。

- 记录名称支持 `@`、相对名（`www`）和完整域名；写入前统一转为完整小写名称并校验是否属于该托管域名。
- 修改前冲突检测：CNAME 不能与其他记录共存，重复记录会被提示。
- 写入前进行值校验：A/AAAA 必须是有效地址，CNAME/NS/MX 必须是域名等。
- 每次变更写入 `dns_record_history` 与操作审计日志。
- 在「全部网站 → 新建站点」开启「同时创建 DNS 解析」，默认探测本机公网 IPv4，也可切换 IPv6 或手动填写。面板调用 `POST /api/sites/dns-ip`（`source` 为 `public4` 或 `public6`），由服务器通过 IPCheck Lite 查询出口地址。若服务器位于 NAT 后，请先确认该地址能接收入站流量。
- 提交 `POST /api/sites` 时，`create_dns: true` 和 `dns_ip` 指定要写入的地址，未传地址时沿用设置项 `server_ip`。同一域名的多个端口只处理一次。仅在建站时写入一次 A 或 AAAA 记录，后续自动跟踪地址变化需要单独配置 DDNS。
- 返回的 `dns.created`、`dns.existing`、`dns.errors` 分别列出新建、已指向目标的域名和错误。已有其他同类型地址或 CNAME、泛域名、未托管域名均跳过并提示。解析失败不撤销已创建的站点。

## 2. DDNS

接口前缀为 `/api/dns/ddns`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/dns/ddns?zone_id=` | 规则列表（含离线限制说明） |
| POST | `/api/dns/ddns` | 新增规则 |
| POST | `/api/dns/ddns/:id` | 修改地址来源、网卡、检测周期、启用状态 |
| POST | `/api/dns/ddns/:id/run` | 立即检测并更新 |
| GET | `/api/dns/ddns/:id/history` | 更新历史（旧 IP、新 IP、是否变更、解析验证结果） |
| DELETE | `/api/dns/ddns/:id` | 删除规则 |

规则字段：

- `zone_id`、`name`、`type`：`A`（IPv4）或 `AAAA`（IPv6）。
- `source`：`public4` / `public6` 分别通过 IPv4 / IPv6 直连 IPCheck Lite（`https://lite.ipcheck.ing/ip`）获取出口地址，超时 5 秒。请求失败或返回地址类型不符时不更新 DNS。`interface` 读取指定网卡地址，网卡留空时使用默认路由网卡。
- `iface`：指定网卡名，仅 `interface` 来源使用。
- `interval`：检测周期，默认 300 秒（30–86400）。

运行逻辑：到达检测周期后获取当前地址；与上次地址及记录值相同则跳过，不重复提交；地址变化时更新记录（记录不存在则自动创建）；更新成功后通过系统解析器验证域名是否解析到新地址；结果写入历史，失败写入告警日志 `logs/notifications.log`。

**单机模式限制**：面板所在服务器完全离线时（断电、整机网络中断），DDNS 无法检测地址或更新记录。

## 3. 解析监控与故障切换

接口前缀为 `/api/dns/failover` 与 `/api/dns/health`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/dns/failover?zone_id=` | 策略列表（含离线限制说明） |
| POST | `/api/dns/failover` | 新增策略 |
| POST | `/api/dns/failover/:id` | 修改策略 |
| POST | `/api/dns/failover/:id/check` | 立即执行一次健康检查与切换判断 |
| POST | `/api/dns/failover/:id/switch` | 手动切换（`{"ip":"..."}`，必须是主 IP 或已配置的备用 IP） |
| GET | `/api/dns/failover/:id/history` | 切换历史与最近健康检查记录 |
| DELETE | `/api/dns/failover/:id` | 删除策略 |
| GET | `/api/dns/health?rule_id=` | 健康检查记录列表 |

策略字段与默认值：

| 字段 | 默认 | 说明 |
|---|---|---|
| `primary_ip` | 必填 | 主服务器 IP（与记录类型同族） |
| `backups` | 必填至少 1 个 | 一个或多个备用 IP |
| `proto` | `http` | `http` / `https` / `tcp` |
| `port` | 80（https 为 443） | 检查端口 |
| `path` | `/` | HTTP 检查路径 |
| `check_host` | 记录域名 | Host 请求头与 TLS SNI |
| `expect_status` | 空（任意 2xx/3xx） | 支持 `200`、`200-299`、`200,204` |
| `expect_body` | 空 | 响应内容必须包含的文本 |
| `interval` | 60 秒 | 检查周期（10–86400） |
| `timeout` | 5 秒 | 请求超时（1–60） |
| `fail_threshold` | 3 | 连续失败多少次后切换 |
| `recover_threshold` | 5 | 连续成功多少次后回切 |
| `cooldown` | 600 秒 | 两次切换之间的冷却时间 |
| `auto_failback` | 开启 | 主服务器恢复后自动回切 |
| `mode` | `auto` | `auto` 自动切换 / `manual` 仅检查并提示 |
| `enabled` | 开启 | 策略开关 |

行为说明：

- 健康检查直接连接目标 IP，同时保留正确的 Host 请求头与 TLS SNI（通过 curl `CURLOPT_RESOLVE` 固定解析到目标 IP），当前 DNS 解析结果不会影响检测。
- 主服务器连续失败达到阈值且不在冷却期时，自动把记录切换到第一个可用备用 IP，并记录切换历史、写入告警日志。
- 切到备用后仍持续检查主服务器，连续成功达到恢复阈值且冷却期已过时自动切回主 IP。
- 手动模式只记录状态与历史，不自动改动记录；可通过手动切换接口切换。
- 同一条记录（域名 + 类型）只能由一个机制控制：已配置 DDNS 规则的记录不能再添加故障切换策略，反之亦然，接口返回明确错误。
- 健康检查与切换历史每个策略保留最近 1000 条，自动清理更早记录。

**单机模式限制**：故障切换依赖面板自身执行检测与修改 DNS。面板所在服务器完全离线时（断电、机房断网、整机网络中断），检测与切换无法继续，需要外部监控或在另一台设备上运行面板。

## 4. 数据表

迁移 v11 新增：`ddns_rules`、`ddns_history`、`failover_rules`、`failover_history`、`health_checks`；迁移 v10 新增 `dns_record_history`。

## 5. 建站实测（真实创建站点 + 解析）

「全部网站」页面提供「实测建站」入口（`POST /api/sites/selftest`，管理员会话 + `X-Wushang: 1`）：真实创建一个静态站点及其 A/AAAA 解析记录，验证本机与公网访问后再按需清理，用于一键确认 Web 服务器、DNS 账号、站点渲染与 80 端口链路是否可用。

请求字段：

| 字段 | 默认 | 说明 |
|---|---|---|
| `zone_id` | 自动 | 托管域名 ID；`domain` 为空时在该域名下生成 `<prefix>.<zone>` |
| `prefix` | `wstest-<6位随机>` | 子域名前缀（字母、数字、连字符，≤50） |
| `domain` | 空 | 直接指定完整测试域名（必须属于已同步且权威的托管域名） |
| `ip` | 自动探测公网 IPv4 | 解析目标地址；支持 IPv4 / IPv6 |
| `verify_public` | `true` | 是否等待公共 DNS（DoH）生效并做公网 HTTP 校验 |
| `wait_seconds` | `20`（0–60） | 等待公共 DNS 解析到目标地址的最长时间 |
| `keep` | `false` | 是否保留测试站点与解析记录 |

执行步骤（响应 `data.steps`，每项含 `id/title/ok/detail/duration_ms`）：

1. `domain`：校验域名并定位托管域名，不触达任何资源。
2. `web`：检查 OpenResty / Nginx 已安装并运行（未启动时尝试启动）。
3. `dns`：刷新记录并做冲突检测后创建 TTL 60、未开启代理的 A/AAAA 记录，不覆盖已有记录。
4. `site`：按与 `POST /api/sites` 相同的模型创建静态站点，写入带「建站实测成功」标记的首页，应用配置并重载。
5. `http_local`：`127.0.0.1:80` + Host 头验证返回 200 且包含标记文本。
6. `dns_public` / `http_public`（`verify_public=true` 时）：通过 Cloudflare / Google DoH 确认解析生效，再固定解析到目标 IP 访问 `http://域名/` 验证 200 与标记文本。
7. `cleanup`（`keep=false` 时）：删除测试站点及本次创建的 DNS 记录；`keep=true` 时改为 `keep` 步骤并返回 `url`、`site_id`、`site_name`。

响应字段：`ok`（全部已执行步骤是否通过）、`domain`、`ip`、`record_type`、`keep`、`kept`、`url`、`site_id`、`site_name`、`duration_ms`、`steps`。`keep=true` 会保留测试站点和解析记录供公网排查，`keep=false` 会在验证结束后自动清理临时站点及本次创建的 DNS 记录。

## 6. 耗时操作的进度联动（任务中心）

所有会创建后台任务的操作在发起后都会自动打开任务中心并展开该任务的实时日志，无需手动到「后台任务」查找：

- 证书中心：申请证书 / 批量续期（`POST /api/certificates/issue`、`POST /api/certificates/renew` 返回创建的任务）；列表存在「签发中」证书时每 3 秒自动轮询刷新，签发结束后自动停止。
- 域名列表：开启「自动签发」且创建了证书任务时自动打开任务中心并聚焦第一个任务（`POST /api/dns/zones/:id` 响应新增 `issue_task_ids`）；存在「签发中」证书的域名同样自动轮询刷新。
- DNS 账号：保存（新增或轮换凭据）后响应新增 `sync_task` 字段（首次同步任务），立即打开任务中心展示同步日志；「同步」按钮同样聚焦对应任务。
- 计划任务：「执行」调用的 `POST /api/cron/:id/run` 现在返回任务 JSON。
- Docker 拉取镜像、软件商店卸载：创建任务后直接打开任务中心。

站点详情「SSL」页签新增「申请证书」按钮：跳转到 `#/ssl/certificates?issue=<站点域名>`，证书中心自动按托管域名（`www.example.com` 归到 `example.com`）预填申请表单中的 DNS 账号与域名，签发后默认部署到匹配站点。
