# Wushang Agent 常驻资源占用优化报告

日期：2026-12-19
范围：Windows 平台采集实现 `src/platform/windows/system.cpp`（本轮唯一修改的源码文件）
验证方式：隔离快照构建（base-src 与 cand-src 除 `system.cpp` 外逐字节一致）+ 同语义差分校验 + 同批 A/B 采样

## 1. 结论

在保持首帧/增量快照语义一致（差分校验零差异）的前提下，订阅场景的常驻 CPU 明显下降：

| 场景（45s，每 5s 采样） | 优化前单核 CPU | 优化后单核 CPU | 变化 |
| --- | ---: | ---: | ---: |
| `processes@1s` | 2.844% | 1.525% | **-46.4%** |
| `services@1s` | 1.248% | 0.381% | **-69.5%** |
| `connections@1s` | 0.936% | 0.867% | **-7.4%** |
| 全部订阅 `@1s` | 4.542% | 2.046% | **-55.0%** |
| `idle`（无订阅） | 0.312%（复测） | 0.468%（复测） | 基本不变（差异约 1 个 15.6ms 调度 tick，且改动函数不在 idle 路径上） |

内存与句柄保持稳定：全部订阅场景工作集约 27→28.7MB（基线 27→28.4MB），句柄 338→339（基线 338→341），无泄漏迹象。

## 2. 实施的改动

1. **`processes()`：按 `pid:start` 缓存进程静态属性**
   - 每 tick 仍实时读取 CPU、读写字节和内存等动态指标；
   - 可执行文件路径（`QueryFullProcessImageNameW`）和用户名（`OpenProcessToken` + `GetTokenInformation` + `LookupAccountSidW`）按同一 `pid:start` 复用上一 tick 结果；
   - 空值不缓存，权限恢复后下一 tick 会重试；进程退出或 PID 复用（start 变化）自然淘汰旧条目。
2. **`services()`：缓存 SCM 静态配置，TTL 30–40s 错峰刷新**
   - 每个服务的启动类型、延迟启动、运行账户、描述、identity 从每 tick 4 次 SCM 调用改为带 TTL 的缓存读取；TTL 为 `30s + hash(name)%10s`，刷新失败时清除该条目并保持原有 partial 行行为；
   - 服务实时状态（running/stopped/pid）仍每 tick 实时刷新；已消失的服务在刷新时从缓存清理；
   - 管理动作 `control()` 使用 `servicesImpl(..., refresh=true)` 强制直读 SCM，避免缓存导致的授权校验 TOCTOU。
3. **`connections()`：复用 TCP/UDP 表查询缓冲区**
   - 使用 `thread_local std::vector<BYTE>` 复用 `GetExtendedTcpTable` / `GetExtendedUdpTable` 的输出缓冲，减少每 tick 的大块分配与释放。

## 3. 语义一致性校验

- **单元测试**：隔离构建基线与候选均为 38 tests / 36 passed / 2 skipped（跳过项为需显式开启的 XDB/上游用例）。
- **差分 oracle**：基线与候选并发连接各自回环 WSS 面板，对比首帧完整快照与后续 delta：
  - 只读模式（`processes` / `services` / `connections` / `startup`）：rows 267/291/145/338 两侧一致，label diffs、static metric diffs、allowed diffs 均为 0，label key shapes 一致；
  - 管理模式（`processes` / `services` / `startup`）：同样全部为 0；
  - 两侧二进制使用相同文件名 `wushang-agent.exe`（此前仅有的 1 处 allowed 差异已确认是不同文件名触发 `manageable()` 后缀排除的测试假象，同名重跑后消失）。
- **空闲守卫**：候选完整 45s 批次首场景出现一次冷启动伪影（工作集 21.4→27.0MB、句柄 244→341、读 1.37MB、CPU 0.78s，明显是启动初始化被计入采样窗）；单独复测 20s 后工作集 26.7→26.9MB、句柄 340→340、读 2.9KB，CPU 0.468% 对基线 0.312%，回到正常底噪区间。

## 4. 已知语义边界

- `processes` 的路径/用户名按进程实例缓存：若一个运行中的可执行文件被重命名，路径变化要到进程重启才反映；用户名权限刚恢复时最多延迟 1s（空值不缓存）。
- `services` 的静态配置（mode/user/description/identity）最长可能有约 30–40s 陈旧；服务状态、PID 每 tick 实时；管理操作强制直读，不受缓存影响。若要求配置外部修改秒级可见，可缩短 TTL。
- `connections` 缓冲复用不改变任何输出。

## 5. 后续可选优化（本轮未实施）

- 拆分 `systemSample(false)` 中 PDH 的 GPU 通配计数器查询（当前 3s 周期仍会初始化/采集所有 GPU 实例）；
- 减少 `config.toml` + token 的 1s 周期重解析与 SHA-256/HMAC；
- 调整 lws 100ms 定时器与 access worker 250ms 轮询以压低空闲唤醒底噪；
- 若需进一步降低 `connections` 开销，可评估进程名表短 TTL 缓存。

## 6. 复现材料

- 原始测量：`perf-baseline/optimization/ab-baseline.json`、`ab-candidate.json`、`idle-base-retest.json`、`idle-cand-retest.json`
- 差分校验：`perf-baseline/optimization/oracle.json`
- 采样脚本：`perf-baseline/bench.py`
- 基线构建 SHA256：`0648F0A6C1419F4E5647D2EC546C030600CAA63C2CE17D8D07159B9E1088F672`
- 候选构建 SHA256：`A03079A18F8945F57D3C23F2850A9E56D9128E236D297D7F15FEB03001041AE5`