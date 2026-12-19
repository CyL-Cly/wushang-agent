# wushang-agent 常驻资源基线分析（Windows）

> 结论先行：**空闲稳态很轻且无泄漏迹象；CPU 热点集中在订阅态的全量采集，不在序列化或网络发送。**
> 优先级：`processes()` ≈ 24ms/次（约 260 个进程） > `services()` ≈ 25ms/次（约 290 个服务） > `connections()` ≈ 6ms/次 > `performance` 细采样 ≈ 6ms/次 > 空闲底噪 0.43% 单核。
> 本轮只做基线测量与瓶颈定位，**未修改业务代码，未做优化候选的 A/B，收益均未测量**。

## 1. 测量合同与环境

| 项 | 值 |
| --- | --- |
| 二进制 | `dist/windows-amd64/wushang-agent.exe`（v2.1.7，2026-12-18 16:22:39，8,599,552 字节） |
| SHA256 | `D36B9CFB97BD5DA666E1E714EA8B11519DC7E9713AC52858191EDCD17C8354A5` |
| 源码 | HEAD `d6232e5`；工作区有其他未提交改动，但核心采集/传输文件与 HEAD 一致（本轮分析基于 HEAD 源码） |
| 主机 | Windows 11 IoT 企业版 LTSC 10.0.26200 x64；AMD Ryzen 7 8745HS（8C/16T）；30.8 GB 内存 |
| 负载指纹 | 约 261 个进程、291 个服务、128 条 TCP、17 条 UDP |
| 方法 | 本机回环 WSS 面板 + 真实 `wushang-agent.exe run`；每个场景新进程、预热 1s；用 `GetProcessTimes` / `GetProcessMemoryInfo` / `GetProcessHandleCount` / `GetProcessIoCounters` 采样 |
| 复现 | `python perf-baseline/bench.py dist/windows-amd64/wushang-agent.exe --seconds 25 --out perf-baseline/results.json`（依赖 `websockets==13.1`、`cryptography`） |
| 原始数据 | `perf-baseline/results.json`（含每次采样与面板侧收到的帧统计） |

说明：进程 CPU 时间来自系统计时，粒度约 15.6 ms；20–25s 短场景存在量化误差，因此关键场景另做了 45–120s 复测。表格中的 CPU% 均为**单逻辑核占比**（16 核整机占比需除以 16）。

## 2. 实测结果

### 2.1 主结果（较长时长复测）

| 场景 | 时长 | CPU 秒 | CPU（单核%） | 工作集 KB（起→止） | 私有 KB（起→止） | 句柄（起→止） | 快照帧 |
| --- | ---: | ---: | ---: | --- | --- | --- | ---: |
| 空闲（已连接、无订阅） | 90.1s | 0.391 | **0.43%** | 25,708 → 25,876 | 11,340 → 11,316 | 334 → 334 | 0 |
| `performance@1s` | 45.1s | 0.375 | 0.83% | 25,996 → 26,400 | 11,252 → 11,364 | 337 → 339 | 43 |
| `processes@1s` | 45.1s | 1.281 | **2.84%** | 25,700 → 26,908 | 11,120 → 12,080 | 337 → 336 | 47 |
| `connections@1s` | 45.1s | 0.328 | 0.73% | 25,992 → 26,332 | 11,440 → 11,532 | 334 → 335 | 23 |
| `services@1s` | 45.1s | 0.625 | **1.39%** | 26,240 → 27,324 | 11,532 → 12,508 | 335 → 335 | 17 |
| 全部 4 主题 `@1s` | 120.2s | 4.812 | **4.00%** | 26,856 → 28,172（峰值 29,608） | 11,832 → 13,040 | 338 → 341 | 338 |

- 全部 `@1s` 时 Agent 发出约 1.33 MB / 120s ≈ **11 KB/s**，序列化与网络发送占比很小。
- 90–120s 内工作集、私有内存、句柄均呈平台期波动（工作集 ±1 MB 内），**未观察到单调增长**；订阅态比空闲多约 2–3 MB，主要是 `Collector::cache` 为增量对比保留的各 topic 最新快照。
- 对照：25s 初测中 `processes@1s` 为 3.06%、`connections@1s` 为 0.90%、全部 `@1s` 为 3.66%，与上表同一量级。

### 2.2 低频订阅与一次性项

| 场景 | 时长 | CPU（单核%） | 说明 |
| --- | ---: | ---: | --- |
| `processes@10s` | 20.1s | 0.62% | 4 帧；扣空闲底噪后每次约 20–30ms |
| `connections@10s` | 20.1s | 0.23% | 3 帧，接近空闲底噪 |
| `performance@10s` | 20.1s | 0.16% | 短场景量化偏低，不解读为负收益 |
| `startup@1s` | 20.1s | 0.70% | 仅首轮采集；2 帧；工作集 26.0→29.0 MB，句柄 335→**369** |

`startup@1s` 的句柄 +34 在采集结束后不回落，位置对应首次 `startupInventory` 的 COM / Task Scheduler 初始化（`src/platform/windows/startup.cpp:10-16, 119-130`），属一次性常驻成本，未见持续增长。

### 2.3 每次采集成本估算（扣空闲底噪）

以 90s 空闲的 0.433% 单核为底噪，按低频/高频差与帧数折算：

| 采集函数 | 估算单次成本 | 对应观测 |
| --- | ---: | --- |
| `processes()` | **≈ 23–25 ms/次** | 45s 内约 46 次调用，扣底噪后 1.086s |
| `services()` | **≈ 25–40 ms/次** | 45s 内 17 次；25s 初测折算约 40ms |
| `connections()` | ≈ 6–9 ms/次 | 45s 内 23 次（有效周期被钳制为 ≥2s） |
| `systemSample(true)`（performance 细采样） | ≈ 6 ms/次增量 | 45s 内比空闲多 28 次采样 |
| `startup` 全量清单 | 一次性约数十 ms | 20s 场景 0.141s 总 CPU |

粗算全部 `@1s` 120s：processes ≈ 2.8s + services ≈ 1.0s + connections ≈ 0.35s + performance ≈ 0.45s + 空闲底噪 ≈ 0.52s ≈ 5.1s，与实测 4.8s 在误差量级内吻合（估算略高于实测，说明稳态热路径单次成本可能略低于短场景）。

## 3. 瓶颈定位（源码证据 + 实测命中）

### 3.1 `processes()`：每次重查全部进程的静态字段（首要热点）

实测 1s 订阅占 2.84% 单核（全部订阅 120s 中约 60% CPU），源码机制：

- `src/platform/windows/system.cpp:67-118`：每轮 `CreateToolhelp32Snapshot` 后对每个 PID 执行 `OpenProcess`、`GetProcessTimes`、`GetProcessMemoryInfo`、`GetProcessHandleCount`、`GetProcessIoCounters`。
- `system.cpp:94-95` 每轮每进程调用 `path()`（`QueryFullProcessImageNameW`，`:29-33`）和 `account()`（`OpenProcessToken` + `GetTokenInformation` + `LookupAccountSidW`，`:34-49`）。
- 行 key 已包含 `pid:start_ticks`（`:84`），说明代码已用「实例身份」识别进程，但 `path` / `user` / `started` 等对同一 key 不变的字段**没有缓存**，每秒对 ~260 个进程重复查询。
- 开启 `management` 时每进程还会执行 `manageable()`（`IsProcessCritical`，`:55-63,96`），开销更高。
- 每轮重建完整 `Rows` 后在 `Collector::publish` 做全量字典对比，只发增量（`src/core/collector.cpp:24-63`），但采集端仍为全量成本。

### 3.2 `services()`：每个服务 4 次 SCM 调用（次要热点）

`src/platform/windows/system.cpp:591-666`，`services` 主题有效周期为 `max(interval, 3s)`（`src/core/collector.cpp:106`）：

- 每轮对每个服务执行 `OpenService` + `QueryServiceConfigW` + `QueryServiceConfig2W(delayed)` + `QueryServiceConfig2W(description)`（`:621-650`）——约 291 个服务 × 4 次 SCM 调用。
- 显示名、启动类型、账户、二进制路径、描述、identity 等几乎都是静态配置，却每 3s 全量重查；动态状态其实已由 `EnumServicesStatusExW`（`:601-616`）一次返回。
- `startup` 订阅还会附加 `startupInventory` + 注册表 Run 扫描（`:653-664`）。

### 3.3 `connections()`：每轮重建进程名表与两层分配

`src/platform/windows/system.cpp:492-563`：

- 每轮重新 `CreateToolhelp32Snapshot` 遍历全部进程构建 `pid→name` 映射（`:495-500`），只为给连接行填进程名。
- TCP/UDPv4/v6 四张表均采用「先取长度、再分配 vector、再取数据」两段式（`:501-511`），加上每条连接的多个 `string` 拼接与 protobuf 行分配（`:512-537`）。

### 3.4 空闲底噪 0.43% 单核（约 4ms CPU/s）

即使无任何订阅，Agent 仍持续做四类工作：

1. **每 3s 一次 `systemSample(false)`**（`src/core/collector.cpp:64-79`，`idle=3s`）：内部包含 PDH 采集、`GetIfTable2`、TCP/UDP 统计等（`src/platform/windows/system.cpp:251-491`）。
   - PDH 查询把 `\GPU Engine(*)\Utilization Percentage` 等通配计数器注册进同一个 query（`system.cpp:175-199`），`PdhCollectQueryData` 每次都会更新全部计数器（`:201`），即使 `detailed=false` 时干脆跳过格式化 GPU 计数器（`:204`）。
   - `counters(rows, detailed || now >= nextGPU)`（`:421`）使未订阅 performance 时空闲进程也每 10s 全量格式化 GPU 计数器并调 DXGI（`:419-430`）。
2. **每 1s 重读并解析配置**：主循环 `sleep 100ms × 10` 后 `apply(setup::readServers())`（`src/transport/socket.cpp:355-368`）→ 重读 `config.toml`（`src/app/setup.cpp:171-178,298`）与 token 文件（`:219`）→ 每秒对每台服务器做一次凭据 SHA256（`src/access/worker.cpp:91-100,111-125`）。90s 空闲 `ReadTransferCount` 增量约 12.8 KB（≈142 B/s）。
3. **每 100ms 的 libwebsockets 定时器**：`lws_set_timer_usecs(w, 100000)`（`socket.cpp:195,202`），每秒 10 次唤醒执行 `Connection::tick`；其中 8s 一次心跳、队列为空时每 100ms 检查一次 `collector.tick()`。
4. 每 10 分钟一次 Host 帧（可忽略）。

以上属于功耗/底噪层面，绝对值不大；若目标是笔记本续航或极限低占用，可优先处理。

## 4. 优化候选（仅方向与预期机制，均未实施、未测量收益）

按预期收益排序；每个候选落地前都应先固定语义（oracle）再按同一 `bench.py` 合同做单变量 A/B。

1. **`processes()` 按 `pid:start` 缓存静态字段**
   - 机制：首次见到的 key 才查询 `path`、`user`、`started`（以及 `management` 下的 `manageable` 结果）；后续 tick 只刷新 CPU/内存/句柄/IO 等动态 metrics；`old = move(next)` 时顺带清理消失的 key（key 含启动时间，PID 复用自然失效）。
   - 预期：直接消掉每进程 `QueryFullProcessImageNameW` + token/SID 查询，需验证是否占单次 24ms 的主体（未拆测量，需补实验）。
   - 语义风险：空结果/权限变化是否允许负缓存需确认；行集合、key、labels、metrics、delta 必须与基线完全一致。
2. **`services()` 静态配置缓存 + 动态状态刷新**
   - 机制：以服务名为键缓存配置类字段（显示名、启动类型、delayed、账户、binaryPath、identity、描述），只对新增服务或缓存过期/管理动作后重查；每轮仍用 `EnumServicesStatusExW` 更新 running/stopped/pid 等动态字段。
   - 语义风险最高：`identity` 用于 `control()` 的二次校验（`system.cpp:667-727`），缓存过期可能造成 TOCTOU，必须保证管理动作前强制刷新或校验时直读。
3. **`connections()` 复用与减配**
   - 机制：进程名映射复用短 TTL 缓存（或直接复用 processes 采集结果）；TCP/UDP 表 buffer 改为 `thread_local` 复用，避免每轮两次系统调用与重新分配。
   - 预期收益中等（约 0.73% 单核中的一部分），语义风险低。
4. **空闲底噪优化**
   - PDH：把 GPU Engine / GPU Adapter Memory / CPU per-core 等只在 `performance` 或每 10s GPU 刷新时需要的计数器拆到独立 query，空闲 3s 轮次只保留磁盘等 State 必需项。
   - 配置热加载：先比较文件 size/mtime，变化才解析；或把 1s 轮询放宽到 2–3s（会改变热加载延迟）。
   - 定时器：100ms 唤醒改为 250–500ms 或按下一截止时间调度（会轻微改变 1s 采样节奏）。
5. **`startup` 首次采集**：COM/Task Scheduler 初始化带来的 +34 句柄属一次性常驻，若对句柄数敏感可单独评估；当前不是持续泄漏。

## 5. 未验证项与限制

- 只测了 Windows x64；Linux / OpenWrt 使用各自 `system.cpp`，不在本轮结论范围。
- 未使用函数级 profiler/采样栈；每次调用成本由「高频/低频订阅差 + 空闲底噪 + 帧数」折算，属于场景级归因，不是逐 API 计时。
- CPU 计时粒度 15.6ms、短场景单次运行，个别低占比场景（如 `performance@10s`）可能低于真实速率；关键结论均基于 45–120s 场景。
- 内存/句柄稳定性只观察了 90–120s；长时间（数小时）慢增长未验证。
- 测量期间仓库有并发构建/改动；已通过复制冻结二进制并记录 SHA256 保证被测量版本一致。后续做优化 A/B 时需重新构建新的冻结副本。