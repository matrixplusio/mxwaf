# 每请求工作量预算 / Per-request work budget (N3)

状态：设计，待实现。分支 `feat/req-budget`。2026-11-11 0.1 收尾范围冻结，N3 列为唯一安全阻断项。

## 为什么 / Why

0.1 唯一的真安全项：无认证的请求能让 WAF 处理耗尽 CPU / 内存（跨租户 DoS，实测 OOMKilled 可重启代理）。
给单请求处理设**确定性上界**，任何一项超界即按既定原则「判断不了就放行并记录」停止检查、放行、留痕。
参照 ModSecurity `SecRequestBodyLimit` / `SecRequestBodyInMemoryLimit` 与 Envoy overload manager。

## 现状核实（只读，2026-11-11）/ Verified existing bounds

不是从零开始。引擎已有分层上界：

| 层 | 现有上界 | 位置 |
|---|---|---|
| 规则正则 | rust `regex`（RE2 式，**线性时间**，无灾难性回溯）→ 经典 ReDoS 对规则正则不成立 | `operator.rs` |
| 参数 / 目标 | `DEFAULT_MAX_ARGUMENTS`、`MAX_TARGET_BYTES=256`、`MAX_TARGET_EXCLUSIONS` | `transaction.rs`、`waf.rs` |
| 语义层 | `BUDGET = 512<<10`（512 KiB，约 70 ms） | `semantic.rs:20` |
| 原始扫描 | `RAW_BUDGET = 3<<19`（1.5 MiB） | `waf.rs:757` |
| 上下文层 | `MAX_VALUES=1M`、`MAX_REF_HOPS=1024`、`MAX_PATTERN_SIZE=64KiB`、`MAX_PATTERNS=1000`、`MAX_DEFINITION_BYTES=4MiB` 等 | `context.rs` |
| 请求体字节 | 每路由 `inspect_body_bytes`（检查上限）、`max_body_bytes`（硬上限）、`body_truncated` 策略 | `envoy-module/flow.rs` |

**缺口**（这次补）：
1. 分层字节预算**各自独立**：原始扫描 1.5 MiB 与语义 512 KiB 不共一个账本，攻击者把内容分摊到两层可让单请求被扫的总字节翻倍。
2. 无 **wall-clock deadline** 兜底：病态但合法的输入（巨量小参数、深层可解析结构在各 `MAX_*` 之内叠加）可能在所有字节预算内仍跑很久。
3. 模块侧缺**统一的缓冲水位 + 来源缓解**接线。

## 设计 / Design

### a. 统一工作账本（引擎内）

新增 `Budget`（`waf.rs`）：一个按请求创建的账本，持有
- `bytes_left: usize`——跨语义层与原始扫描**共享**的字节预算（默认 = 当前两者之和上限的保守值，先定 1.5 MiB，压测后调）；两层从同一个 `&mut` 取，取尽即停。
- `deadline: Option<Instant>`——wall-clock 截止；在层边界，以及语义层、上下文层与原始扫描进入时检查，决定是否开下一层。**规则层（CRS 求值）不在其中途被打断**，靠结构性线性界兜底（rust regex 线性 × 共享字节预算 × `max_arguments`，见「不做」）。因此 `max_inspect_ms` 是软性二级兜底，不是硬的每请求时间上限——真实上界是字节预算。注入式时钟（`trait Clock` 或传入 `now` 闭包）以便测试确定化，不让 CI flaky。

`Waf::inspect` 开头构造 `Budget`，按 `&mut` 下传给 `semantic_signals` / `raw_scan_signals` / `context_signals`。现有 `analyze_within(inputs, &mut usize)` 已是「从预算里取」的形状，改为从共享账本取即可，改动面小。

### b. 超界即放行并记录（fail-open，合既定原则）

任一层发现 `bytes_left==0` 或过 `deadline`：停止该层后续工作，推一个信号、置 `Cause::BudgetExhausted`（新增），**不**升 verdict（放行），记事件 + 计数。
- 新 `Cause::BudgetExhausted`（`waf.rs` enum，对齐现有 `TruncatedBody`）。
- 新信号 id `budget-exhausted`（模块侧 `events.rs` 映射原因串，对齐 `body-truncated`）。
- 敏感路由仍可显式配 Block：预算耗尽属「判断不了」，默认放行；路由若配了语义 Block/Combine，按与 `truncated_body` 一致的口径处理（可配拒绝）。

### c. 模块侧（`envoy-module/flow.rs` / `config.rs`）

- **deadline 接线**：每请求起点记起始时刻，构造 `Budget` 时传入 deadline = start + 配置的 `max_inspect_ms`（留默认值，宽到正常流量够不着）。
- **缓冲水位**：请求体缓冲计入全局水位，逼近上限按既有 cgroup/overload 策略拒新连接（把现有雏形接进来）。
- 配置项留默认值，出厂行为等价现状。

### d. 常驻环境缓解（Helm values，不改引擎默认）

- 网关前限并发连接 + 按来源限流（复用行为层每副本频率规则）；文档写明近似、非全局、`trustedProxies` 为空时按对端算。
- 共享网关租户级配额雏形。

## 验收 / Acceptance

- 104 万条正常流量 + 对抗集：误报不升、检出不降，正常流量命中预算为 0 或极低（预算设得够宽）。
- 构造超界用例（巨 body、巨量小参数）→ 确认放行 + `budget-exhausted` 事件/计数，且处理时间有上界。
- 差分测试逐字节一致（除预期的超预算放行路径）。
- `make test` 过，CRS 回归不降。
- **碰引擎 + 请求体 → 攻击者视角独立审查**（只给代码 + security.md，不给实现者结论）。

## 不做 / Out of scope

- 不给规则层每条正则插步数计数：rust regex 已线性（无回溯、无反向引用，灾难回溯型 PCRE 模式直接编译失败），单条正则对输入线性、输入又受字节预算封顶，收益低、改动面大、风险高。后果：`deadline` 不中途打断规则层求值，`max_inspect_ms` 因此是软性兜底而非硬时间墙（上条已注明）。
- 全局（跨副本）限流不做（0.1 沿用每副本近似，已记）。
