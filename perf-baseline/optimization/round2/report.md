# Wushang Agent 常驻资源占用优化（第二轮：空闲底噪与订阅开销）

日期：2026-12-19
范围：`src/platform/windows/system.cpp`、`src/app/setup.cpp`、`src/transport/socket.cpp`（工作区相对 HEAD `1beb17f` 的未提交改动）
验证方式：隔离快照构建（HEAD 与当前工作区源码除上述文件外逐字节一致）+ 单测 + 同语义差分校验 + 同批 A/B 与高精度 CPU 周期采样

> 说明：验证期间仓库 HEAD 出现了并行提交 `1beb17f`（同样优化空闲连接唤醒、collector 增量快照与 Windows 采样）。本报告的基线固定为 HEAD `1beb17f`，候选为当前工作区（保留第一轮 processes/services/connections 缓存与 PDH 拆分，并叠加本轮 setup 配置缓存、socket 主循环改动）。`1beb17f` 自身的收益未计入本轮增量。

## 1. 结论

空闲底噪与各订阅场景 CPU 均进一步下降，且差分校验零差异：

| 场景 | HEAD `1beb17f` | 当前工作区候选 | 变化 |
| --- | ---: | ---: | ---: |
| `idle` 30s（高精度周期） | 187,148,126 cycles | 113,526,011 cycles | **-39.3%** |
| `idle` 90s（CPU 时间） | 0.281s（0.312%） | 0.109s（0.121%） | **-61.2%** |
| `performance@1s` 20s（周期） | 449,924,498 cycles | 385,303,536 cycles | **-14.4%** |
| `processes@1s` 15s（周期） | 2,175,461,832 cycles | 1,099,187,505 cycles | **-49.5%** |
| `services@1s` 15s（周期） | 622,093,013 cycles | 213,735,183 cycles | **-65.6%** |
| `connections@1s` 15s（周期） | 655,540,004 cycles | 572,730,838 cycles | **-12.6%** |
| `startup@1s` 15s（周期） | 242,368,157 cycles | 178,850,579 cycles | **-26.2%** |

常规 30s 采样（warmup 6s）作为辅助（Windows 15.6ms tick 量化，单 tick 约 0.05% 单核）：

| 场景 | 优化前单核 CPU | 优化后单核 CPU | 变化 |
| --- | ---: | ---: | ---: |
| `idle` | 0.208% | 0.052% | 下降（1 tick 量化，以周期数据为准） |
| `performance@1s` | 0.466% | 0.519% | 约 1 tick 抖动；周期结果 -14.4% |
| `processes@1s` | 3.627% | 2.024% | **-44.2%** |
| `services@1s` | 0.622% | 0.467% | **-24.9%** |
| `connections@1s` | 0.932% | 0.881% | **-5.5%** |
| 全部订阅 `@1s` | 4.672% | 2.800% | **-40.1%** |

内存/句柄保持稳定：90s `idle` 句柄 340→340（HEAD 亦为 340→340），工作集 26.8MB 量级（26,804→26,980KB，基线 26,776→26,848KB）；全部订阅工作集 28,384→28,380KB、私有内存 13,516→13,400KB、句柄 334→336（与基线相同）。无泄漏迹象。

## 2. 实施的改动

1. **`setup.cpp`：`readServers()` 配置与 token 元数据缓存**
   - 新增 `FileStamp`（mtime + size）与进程内 `ReadCache`；Windows 使用单次 `GetFileAttributesExW` 获取配置文件及所有 token 文件的元数据，非 Windows 保留 `is_regular_file + file_size + last_write_time`；
   - 仅当配置文件或任一所引用 token 文件的元数据变化时，才重新读取/解析 TOML 并重新执行 `accessip::configure`（SHA-256/HMAC）；未变化时直接复用上次 `servers`；
   - 90s 空闲读盘从 12,782 字节降为 0 字节，30s 空闲从 4,312 字节降为 0 字节。
2. **`socket.cpp`：主循环降低配置轮询频率并在配置未变化时跳过 `apply()`**
   - 配置轮询等待从 `10 × 100ms` 改为 `4 × 250ms`（总周期仍约 1s，停止响应上限由 100ms 变为 250ms）；
   - 仅当 `setup::readServers()` 返回值与当前配置不同（`std::vector<Config>` 比较）时才调用 `apply()`，避免每秒重复重建订阅/刷新连接配置；
   - 各订阅场景的辅助线程周期从约 56–74M/15–20s 降至 11–14M。
3. **`system.cpp`：保留第一/二轮改动并对齐 HEAD 的采样重构**
   - `processes()`：按 `pid:start` 缓存可执行文件路径和用户名（动态 CPU/IO/内存仍每 tick 实时读取）；
   - `services()`：静态配置（mode/延迟启动/账户/描述/identity）按服务 TTL 30–40s 错峰缓存，状态与 PID 每 tick 实时刷新；管理动作 `control()` 强制直读 SCM；
   - `connections()`：复用 TCP/UDP 表查询 `thread_local` 缓冲区；
   - `counters()`：PDH 拆分为 base（CPU/磁盘）与 gpu（GPU Engine/Memory）两个 `thread_local` Query；非 detailed 且未到 10s GPU 刷新窗口时只采集 base，`detailed` 或到期时采集 gpu 并刷新 `gpuCache`/`adapterDetails`；`rows.find("cpu")` 等与 HEAD 的加固改动保持一致。

## 3. 语义一致性校验

- **单元测试**：当前工作区隔离构建 `unit.exe` 共 41 tests / 39 passed / 2 skipped（`Access.OfflinePinnedDatabases`、`Access.LiveLookup`），exit 0；另含 1 个上游 DISABLED 用例。
- **差分 oracle**（HEAD 二进制 vs 当前工作区二进制并发连接各自回环 WSS 面板）：
  - 只读模式：`processes` 296 行、`services` 291 行、`connections` 199 行、`startup` 338 行，两侧完全一致；`label_diffs`、`static_metric_diffs`、`allowed_diffs` 均为 0；
  - 管理模式：`processes` 297 行、`services` 291 行、`startup` 338 行，同样全部为 0。
- **构建**：HEAD 基线 SHA256 `5b559913fd20196caf5669e02d0369821bb7d31e6f91b855686bb7bda5e49bcb`（8,664,064 字节）；候选 SHA256 `e69d7ad56303e288fb71773731cbdd97031164035ea6a54cf779c3d396b6f61d`（8,677,376 字节）。

## 4. 已知语义边界

- `readServers()` 仅以文件元数据（mtime + size）判断变化：若配置或 token 内容被改写但 mtime 与 size 被人为保持不变（例如保留时间戳的覆盖复制），不会触发重载；正常编辑器保存、原子替换、写入新 token 都会更新元数据。
- 主循环停止响应上限由 100ms 放宽到 250ms；配置检测周期仍约 1s。
- `processes` 路径/用户名按进程实例缓存：运行中可执行文件被重命名需进程重启才反映；权限刚恢复时最多延迟 1s（空值不缓存）。
- `services` 静态配置最长约 30–40s 陈旧；管理操作强制直读，不受影响。
- 非 detailed 的 `systemSample` 中 GPU 指标（`state.gpu` / gpu rows）刷新窗口约 10s（原先约 3s）；`performance@1s` 等 detailed 采样仍每 tick 触发 GPU 采集。
- `socket.cpp` 跳过 `apply()` 仅基于规范化后的 `Config` 列表相等；配置元数据未变化时不会重复触发同一配置的应用。

## 5. 复现材料

- 原始采样：`perf-baseline/optimization/round2/ab-head.json`、`ab-candidate.json`、`idle90-head.json`、`idle90-candidate.json`
- 周期采样：`cycles-idle-head.txt`、`cycles-idle-candidate.txt`、`cycles-performance-head.txt`、`cycles-performance-candidate.txt`
- 差分校验：`oracle.json`
- 工具脚本：`tools/thread_cpu.py`、`tools/oracle.py`、`tools/oracle_summary.py`；通用采样脚本 `perf-baseline/bench.py`（已补充 `--warmup` 默认 5s，并修复临时工作目录提前返回不清理的问题）