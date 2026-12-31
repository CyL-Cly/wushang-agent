# CI 与发布指南

[开发指南](development.md) · [项目首页](../README.md)

## 构建分工与发布机制

三个平台统一通过 [GitHub Releases](https://github.com/CyL-Cly/wushang-agent/releases) 提供安装包和自动更新。独立的 [Go Dashboard](https://github.com/CyL-Cly/wushang-panel#从源码构建) 在本机编译。

| 平台 | 编译环境 | 入口 |
| --- | --- | --- |
| `linux-amd64` | GitHub Actions，Ubuntu 24.04 | 构建 panel-web，然后执行 `sh build.sh linux` |
| `openwrt-25.12-arm64` | GitHub Actions，[OpenWrt SDK](../.ide/Dockerfile.openwrt) | 容器内执行 `sh build.sh openwrt` |
| `windows-amd64` | 本机 Windows | `build.cmd` |

[Agent release 工作流](../.github/workflows/release.yml) 可以手动选择 Linux 或 OpenWrt 试构建。手动运行仅保留三天构建产物，不签名、不发布。推送平台版本标签时才会签名和发布。

## 单平台发布

三个平台的版本分别记录在 [packaging/versions.json](../packaging/versions.json)。最后一个共用版本是 2.2.6。从仓库根目录运行以下 PowerShell 命令。每条命令都是独立示例。

| 目标 | 命令 | 标签示例 |
| --- | --- | --- |
| Linux 面板与 Agent | `.\release.ps1 patch -Platform Linux -Yes` | `linux-v2.2.7` |
| Windows | `.\release.ps1 patch -Platform Windows -Yes` | `windows-v2.2.7` |
| OpenWrt | `.\release.ps1 patch -Platform OpenWrt -Yes` | `openwrt-v2.2.7` |

`-Platform` 也接受表中的完整平台标识。省略该参数或使用 `-Platform all` 会发布全部平台。`patch`、`minor` 和 `major` 按各自当前版本递增。全平台指定一个数字时，该版本必须对每个平台都有效。

```powershell
# 预览指定版本
.\release.ps1 2.3.0 -Platform Linux -DryRun

# 发布前交互确认
.\release.ps1 2.3.0 -Platform Linux

# 接管已经推送的发布任务，或单独验收
.\release.ps1 -Watch linux-v2.3.0
.\release.ps1 -Verify linux-v2.3.0
.\release.ps1 -Verify windows-v2.2.13
```

[发布脚本](../packaging/release.py) 只操作 GitHub 的 `origin`。需要 Python 3、OpenSSL 3、Git 和已登录的 GitHub CLI 或 `GH_TOKEN`。使用 `-NotesFile` 指定 UTF-8 更新说明，使用 `-NoWait` 跳过等待远程任务。默认等待 135 分钟，可用 `-Timeout` 调整。OpenWrt 在首次构建或缓存失效时会重建 SDK。Windows 使用本机 `.signature/update-ed25519.pem`，Linux 和 OpenWrt 的签名步骤使用仓库密钥 `RELEASE_ED25519_KEY`（PEM 的 Base64）。签名公钥必须与 Agent 内置公钥一致。

全平台发布先在本机完成 Windows 构建、测试和上传，再推送 Linux 和 OpenWrt 标签。两个工作流并行编译，按顺序发布。避免另行启动并发发布。若构建失败，可在 GitHub 重新运行失败任务，再用 `-Watch` 检查结果。已发布的资产禁止替换。

## 自动更新

- 每次先校验安装包、可执行文件、两份 Ed25519 签名清单、SBOM、构建记录及 SHA-256，再上传草稿。草稿同时携带上次正式版中其他平台的签名清单，发布成功后设为最新正式版。
- Agent 和安装脚本从 `releases/latest/download/` 获取对应平台的签名清单，验证签名后从 `releases/download/<平台>-v<版本>/` 获取程序或安装包。每个平台都需要在 GitHub 首次发布后才能下载。更新源失效的旧客户端需手动升级一次。
- 国内下载使用 `https://gh-proxy.com/https://github.com/CyL-Cly/wushang-agent/releases/…`，海外优先直连。连接失败时尝试另一条路径。Dashboard 按请求 IP 的离线归属地选择安装路径，独立安装和更新可按系统时区判断。可设置环境变量 `WUSHANG_UPDATE_REGION=cn` 或 `direct` 指定首选路径。上传及 API 令牌始终只发往 GitHub。
- OpenWrt 使用 25.12.6 armsr/armv8 SDK。更新 SDK 或依赖后重新检查目标固件的 libubus、libubox、libblobmsg_json ABI。缓存键由 Dockerfile 内容决定。
