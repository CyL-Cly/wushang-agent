# CI 与发布指南

[开发指南](development.md) · [项目首页](../README.md)

## 构建分工与发布机制

为缩短编译时间，先区分两个项目。**[Go Dashboard](https://github.com/CyL-Cly/wushang-panel#从源码构建) 在本机编译**，包括 Linux 和 Windows 包。Linux 服务器管理面板随本仓库的 Linux Agent 一起在 CNB 编译。

Agent 按下表选择编译平台。三个平台的成品都会上传到 CNB Release，不能根据下载地址判断编译平台。

| 平台 | 构建方 | 配置文件 / 作业 | 产物 | 发布去向 |
| --- | --- | --- | --- | --- |
| `linux-amd64` | CNB | [`.cnb.yml`](../.cnb.yml)（`.release-linux`，镜像 `dev-env:latest`，16C） | `.tar.gz` + `.bin` + `.manifest` | CNB Release |
| `openwrt-25.12-arm64` | CNB | [`.cnb.yml`](../.cnb.yml)（`.release-openwrt`，镜像 `openwrt-sdk:latest`，含 OpenWrt 25.12.6 SDK） | `.tar.gz` + `.bin` + `.manifest` | CNB Release |
| `windows-amd64` | GitHub Actions | [`.github/workflows/release.yml`](../.github/workflows/release.yml)（单 job `windows-release`，启用 vcpkg 二进制缓存，不构建 `panel-web`） | `.zip` + `.bin` + `.manifest` | GitHub Release + CNB Release |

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
.\release.ps1 -Verify v2.2.6
```

[发布脚本](../packaging/release.py) 检查工作区、远端和标签，只提交所选平台的版本变更，从该平台上次发布生成更新说明，再把主线和平台标签推送到两个远端。只有匹配平台的正式发布任务会启动。推送主线仍按常规触发测试和 Linux 预发布。`-NoWait` 可在推送后返回，`-NotesFile` 可指定 UTF-8 更新说明。

**发布 Windows Agent 时不要加 `-LocalWindows`**。该参数会跳过 GitHub Actions，改在本机编译、签名和上传。

## 自动更新和兼容性

- 每个平台的正式 Release 包含该平台安装包、程序、签名清单和 `SHA256SUMS`。单平台发布无需等待其他平台。
- CNB 将 `stable` 设为最新正式版。首次发布时从 v2.2.6 补齐未更新的平台，此后只替换目标平台文件并汇总校验值。各客户端通过 `latest/download` 获取本平台清单。
- 新版客户端下载对应平台标签下的程序。2.2.6 及更早版本仍使用 `download/vX.Y.Z/`，发布脚本会在该兼容地址提供相应的程序。两个平台可以在不同时间使用同一个数字版本。请保留兼容标签。
- 发布后校验目标平台的签名、更新清单、兼容下载。Windows 还会检查 GitHub Release。`prerelease` 预发布包不参与自动更新。

### 手动签名

将目标平台压缩包放入 `dist/v<版本>/`，签名时指定平台。

```powershell
.\packaging\sign-release.ps1 -Version 2.2.7 -Platforms windows-amd64
```

Linux / OpenWrt 侧也可使用 [`packaging/sign-release.sh`](../packaging/sign-release.sh)。发布签名私钥仅保存在本地受保护的 `.signature/` 目录，切勿提交到仓库。

## 密钥与镜像维护

- **GitHub Secrets**：
  - `RELEASE_ED25519_KEY`：`.signature/update-ed25519.pem` 的单行 base64 编码（不是 PEM 原文）；
  - `CNB_TOKEN`：用于将 Windows 产物同步到 CNB 并更新 Windows 下载。
- **CNB 密钥仓库**：`runner_action/key` 仓库 `main` 分支的 `wushang-agent.yml`（包含同名 `RELEASE_ED25519_KEY`）。
- **重建 OpenWrt 交叉编译镜像**：仅在 SDK 或依赖变化时推送分支触发 `.openwrt-image`：

```sh
git push cnb main:refs/heads/ci/openwrt-image
```

- **查看 OpenWrt 流水线日志**：OpenWrt 构建与镜像流水线的 `endStages` 会将日志强制推送到 `ci/logs` 分支，可通过以下命令拉取查看：

```sh
git fetch cnb ci/logs --force
git show FETCH_HEAD:openwrt-build.log
```

## 关键维护约束

- CNB buildkit 环境中 `tar` 解压必须加 `--no-same-owner`。
- OpenWrt 交叉链接必须在 `CMakeLists.txt` 中通过 `target_link_options` 显式传入 `-L` 和 `-Wl,-rpath-link`（`target_link_directories` 与 toolchain 文件中的 `link_directories` 会失效）。
- OpenWrt 产物动态依赖 `libubus`、`libubox`、`libblobmsg_json` 的日期版本 SONAME，部署前需确保与目标固件 ABI 匹配。
- 创建 CNB 草稿 Release 时必须设置 `make_latest=false`，避免抢占当前正式 `latest`。
- 调用 CNB `verify_url` 确认上传时必须携带 `Content-Type: application/json` 与 `{}` 请求体。
