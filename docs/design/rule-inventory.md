# 规则清单 / The rule inventory

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

---

## 1. 用途 / What it is for

写策略的一方（控制面、界面、运维）要知道一份规则集里有哪些规则、排除一条规则会带来什么后果。清单把这些写成一份 JSON，由引擎自己的代码算出来，所以它说的就是模块实际怎么做。

Whoever writes policies (the control plane, a UI, an operator) needs to know which rules a rule set has and what excluding one does. The inventory writes this down as JSON, computed by the engine's own code, so it says what the module actually does.

```
mxwaf-rules inventory <规则路径 / rule path>...
```

路径的写法与顺序同模块配置里的 `rules` 行。网关镜像在构建时生成两份：`/etc/mxwaf/crs/inventory.json` 对应默认的加载方式（`crs-setup.conf`、`mxwaf-setup.conf`、`rules/`、之后的 `mxwaf-defaults.conf`），`inventory-crs-only.json` 对应只加载规则集本身。用哪一份，看哪一份的 `sources` 与配置的 `rules` 行完全一致。

The paths are given as, and in the order of, the module configuration's `rules` lines. The gateway image generates two at build time: `/etc/mxwaf/crs/inventory.json` for the default layout (`crs-setup.conf`, `mxwaf-setup.conf`, `rules/`, then `mxwaf-defaults.conf`) and `inventory-crs-only.json` for the rule set alone. The one to use is the one whose `sources` are exactly the configuration's `rules` lines.

---

## 2. 格式 / Format

```
{"version":1,
"sources":[
{"path":"/etc/mxwaf/crs/crs-setup.conf","sha256":"…"},
{"path":"/etc/mxwaf/crs/rules","sha256":"…"}],
"rules":[
{"id":942100,"phase":2,"tags":["attack-sqli",…],"severity":2,"blocks":false,"control":false,"steers":false,"removed":false,"releases":["sqli"],"agrees":["sqli"]},
…],
"not_running":[
{"id":…,"reason":"…"}]}
```

| 字段 | 含义 |
|---|---|
| `version` | 格式版本，现在是 `1`；字段的含义只随它改变 |
| `sources[].sha256` | 与模块配置的 `rules_sha256` 是同一个算法（同一份代码）。**只有当 `sources` 的路径、顺序、个数与网关配置的 `rules` 行完全一致、且每个摘要都对上时**，清单才描述那台网关：中间多一个文件就能移除规则、改默认动作，而每个来源的摘要照样对得上 |
| `rules` | 加载了、能执行的规则，按 `id` 升序；同样的文件每次输出的字节相同 |
| `blocks` | 规则能结束请求 |
| `control` | 规则只读 `TX` 变量或什么都不读：设变量、累加分数、控制流程；排除它会改变别的规则的行为。**这是按规则的形式判断的**，`false` 不等于排除它没有副作用，见 `steers` |
| `steers` | 规则带有改变请求处理方式的 `ctl`：请求体怎么解析、引擎模式、别的规则看哪些规则或值。规则可以看请求、同时这样做（CRS 901350 让类型不明的请求体按表单解析），排除它可能改变检查的范围。判断偏宽：排除某些这类规则反而会收紧 |
| `removed` | 规则文件里自己移除了它；这时 `blocks`、`control`、`steers` 为 `false`，`releases`、`agrees` 为空 |
| `releases` | 排除或移除这条规则后，语义层在 `block` / `combine` 下不再拦的发现种类：这条规则编号所属类别的种类（[crs-coverage.md](crs-coverage.md)），不按标签推；不属于任何类别、或类别还没有发现来源的规则为空（见 `semantic.md` 第 4 节） |
| `agrees` | 这条规则命中时，`combine` 认为与之一致的发现种类；只有记录日志、在请求阶段（不是阶段 5）的规则才有 |

写策略的一方判断「排除这条规则是否放宽」时，应把 `blocks`、`control`、`steers` 任一为 `true` 或 `releases` 非空都算作放宽。
| `not_running` | 加载了但不能执行的规则与原因；排除它们不改变什么 |

所有字符串是纯 ASCII：规则文件里可打印 ASCII 以外的字符、双引号、反斜杠按 JSON 的 `\uXXXX` 写（UTF-16 码元），JSON 解析器读回的就是规则文件里的原文。

| Field | Meaning |
|---|---|
| `version` | The format version, now `1`; field meanings change only with it |
| `sources[].sha256` | The same algorithm (the same code) as the module configuration's `rules_sha256`. **The inventory describes a gateway only when the paths, order and number of `sources` are exactly those of the gateway's `rules` lines and every digest matches**: one more file in between can remove rules or change the default action while each source's digest still matches |
| `rules` | Rules that were loaded and can run, in ascending `id`; the same files always give the same bytes |
| `blocks` | The rule can end a request |
| `control` | The rule reads only `TX` variables or nothing: it sets variables, adds up scores or steers evaluation. Excluding it changes what other rules do. **Judged from the rule's form**: `false` does not mean excluding it has no effect; see `steers` |
| `steers` | The rule carries a `ctl` that changes how the request is processed: how its body is parsed, the engine mode, which rules or values other rules see. A rule can look at the request and do this (CRS 901350 has a body of no known type read as a form), so excluding it can change what is inspected. Judged broadly: excluding some such rules tightens instead |
| `removed` | The rule files remove it themselves; then `blocks`, `control` and `steers` are `false` and `releases` and `agrees` are empty |
| `releases` | The kinds of semantic finding that no longer block under `block` / `combine` once this rule is excluded or removed: those of the category the rule's id belongs to ([crs-coverage.md](crs-coverage.md)), not inferred from its tags; empty for a rule in no category, or in one nothing reports findings for yet (see `semantic.md` section 4) |
| `agrees` | The kinds of finding that `combine` takes this rule's match to agree with; only rules that log, in a request phase (not phase 5), have any |

Whoever writes policies should count excluding a rule as a relaxation when any of `blocks`, `control` and `steers` is `true` or `releases` is not empty.
| `not_running` | Rules that were loaded and cannot run, with the reason; excluding them changes nothing |

All strings are plain ASCII: characters of the rule files outside printable ASCII, double quotes and backslashes are written as JSON `\uXXXX` escapes (UTF-16 code units), so a JSON parser reads back what the rule files say.

---

## 3. 验证过的 / What has been verified

测试 `crates/rules/tests/inventory.rs`，对规则集 v4.30.0（`scripts/fetch-crs.sh` 钉住的版本）：两次输出逐字节相同；两个来源的摘要与样例配置钉住的 `rules_sha256` 一致；626 条能执行、2 条不能；按 `id` 升序；942100、944150、949110、901350 的字段如上表所述；被移除的规则与不记录日志的规则另有测试。CRS v4.30.0 里 `steers` 为 `true` 而 `control` 为 `false` 的有 5 条（901350、905100、905110、920539、941010）。

The test `crates/rules/tests/inventory.rs`, against rule set v4.30.0 (the version `scripts/fetch-crs.sh` pins): two runs give the same bytes; the two sources' digests equal the `rules_sha256` the sample configuration pins; 626 rules run and 2 do not; ids are ascending; rules 942100, 944150, 949110 and 901350 carry the fields the table describes; removed rules and rules that do not log have tests of their own. In CRS v4.30.0, 5 rules have `steers` true and `control` false (901350, 905100, 905110, 920539, 941010).
