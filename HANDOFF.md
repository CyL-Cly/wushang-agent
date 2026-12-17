# HANDOFF

> 交接文档：记录当前进度、已验证功能、未完成项目、测试结果与下一个阶段。每次阶段完成后更新。

## 1. 当前位置

- 分支：`feat/server-panel`
- 起点：`660a2bb`（`feat(panel): server panel subcommand with sites, files, security, docker, terminal and web UI`）
- 检查点标签：`checkpoint/pre-server-panel-dev`
- 当前阶段：**P0 完成基线，准备进入 P1**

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
| 现有单元测试 | 通过 | `ctest`，1/1 |
| 面板进程启动 | 通过 | `wushang-agent panel --data-dir /tmp/paneltest --port 18888 --bind 127.0.0.1` |
| 面板 HTTP 响应 | 通过 | 根路径 200，未登录 API 401 |

尚未验证：Linux 实机完整功能、四家 DNS 联调、证书签发闭环、浏览器自动化。

## 4. 现状盘点（静态审查结论）

- 后端 `src/panel` 约 250 KB，单文件体积大（`api_sites.cpp` 53 KB、`api_software.cpp` 35 KB、`api_dns.cpp` 34 KB）。
- 前端 `panel-web` 为单文件 `app.js`（139 KB）+ `index.html` + `style.css`，需整体重构。
- 数据库为单次 `initSchema()` 建表，无迁移机制；DNS 凭据明文 JSON。
- 任务系统为进程内内存任务，重启丢失。
- 面板需通过 `panel` 子命令启动，且安装脚本依赖监控配对。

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

## 6. 下一个阶段（P1）

1. `src/app/main.cpp` 默认进入面板，移除 `panel` 子命令；新增 `info` / `reset-password` / `reset-entry` / `reset-network` / `doctor` 管理命令。
2. `panel_main.cpp` 初始化：随机入口、20+ 位随机密码、Argon2id、自签名证书、默认 HTTPS。
3. 安全入口统一校验与无特征 404。
4. 会话与登录限速、只读账号后端强制（含 WebSocket）。
5. 修复已知问题 1、2、4、5、15。

## 7. 约束提醒

- 不提交真实账号、DNS 密钥、证书私钥、密码和测试服务器数据。
- 不下载、安装或使用 PHP。
- 未经授权不在生产服务器执行破坏性测试、切换 DNS 或覆盖现有证书。
- 宝塔参考页面含真实服务器数据与第三方资源，不得打包进产品。
