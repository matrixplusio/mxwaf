# 规则引擎设计 / Rule Engine Design

**状态 / Status**：草稿，随代码更新 / Draft, updated with the code
**日期 / Date**：2026-10-13
**对应代码 / Code**：`crates/engine/`

每一节先中文、后英文，内容一致。本文描述引擎**现在的实现**；还没做的部分单独列在第 10 节，标注「未验证」的是没有对照参考实现源码确认过的行为。总体架构见 [architecture.md](architecture.md)，请求流程与防绕过见 [detection.md](detection.md)。

Each section is written in Chinese first, then English, with the same content. This document describes the engine **as implemented today**; what is not built yet is listed separately in section 10, and "unverified" marks behaviour that has not been confirmed against the source of a reference implementation. For the overall architecture see [architecture.md](architecture.md); for the request flow and evasion resistance see [detection.md](detection.md).

---

## 1. 引擎是什么 / What the engine is

引擎是一个 Rust 库：输入是规则文件和一个 HTTP 请求，输出是裁决（放行或拦截）和命中的规则列表。它不知道 Envoy 的存在，不做网络收发，不读文件系统。进程内模块、ext_proc 服务、离线测试三种用法都调用同一个库。

规则语言是 ModSecurity 的规则语法，目标是直接运行 OWASP 核心规则集。

```rust
let waf = Waf::new(RuleSet::compile(&sources, &data_files)?);  // 加载一次，线程间共享 / load once, share across threads
let decision = waf.inspect(&request, &policy);                 // 每个请求调用一次 / once per request
match decision.action {                                        // decision.signals 说明原因 / the signals say why
    Action::Allow => { /* 转发 / forward */ }
    Action::Block { status } => { /* 返回 status / respond with it */ }
}
```

The engine is a Rust library: it takes rule files and one HTTP request, and returns a verdict (allow or block) and the list of rules that matched. It knows nothing about Envoy, does no network I/O and does not read the file system. The in-process module, the ext_proc service and offline tests all call the same library.

The rule language is the ModSecurity rule language, and the goal is to run the OWASP Core Rule Set as it is.

---

## 2. 两条路径 / Two paths

```
 加载（低频，可以慢）/ load (rare, may be slow)

   rule files ──> lexer ──> parser ──> syntax tree + diagnostics
                                            │
                              any diagnostic│ ──> load fails
                                            v
                                        compiler ──> RuleSet (immutable) + LoadReport
                                            ^
   data files (phrase lists) ───────────────┘

 求值（每个请求，必须快）/ evaluate (every request, must be fast)

   Request ──> Transaction ──> phase 1 (headers) ──> phase 2 (body) ──> Decision
   Response ──────────────────> phase 3 (headers) ──> phase 4 (body) ──> Decision
                                phase 5 (logging), always
                   │                                                      ├─ interruption (rule, status)
                   └─ per-request state: TX variables,                    ├─ matches
                      removed rules, matched values                       └─ body_not_parsed
```

所有能在加载时做的事都在加载时做：名字解析、宏拆分、操作符参数解析、默认动作继承、跳转目标检查。求值路径上不解析规则文本，不编译任何模式。

`RuleSet` 加载后不可变，可以被多个线程同时使用；每个请求的可变状态都在 `Transaction` 里，请求结束即丢弃。

Everything that can be done at load time is done at load time: name resolution, macro splitting, operator-argument parsing, default-action inheritance and jump-target checks. The evaluation path never parses rule text and never compiles a pattern.

A `RuleSet` is immutable once loaded and can be used from many threads at once; all per-request mutable state lives in a `Transaction` and is dropped when the request is done.

---

## 3. 模块 / Modules

| 模块 | 职责 |
|---|---|
| `seclang/lexer` | 续行拼接、注释、切词、引号 |
| `seclang/parser` | 指令、变量列表、操作符、动作列表；产出语法树与诊断 |
| `seclang/names` | 语言定义的全部名字（变量、操作符、动作、转换函数、指令） |
| `ruleset` | 编译：语法树 → 可执行规则集；加载报告 |
| `transaction` | 求值：阶段、规则链、跳转、动作、裁决 |
| `variables` | 引擎能提供的变量表 |
| `operator` | 操作符的编译与求值 |
| `transform` | 转换函数 |
| `template` | `%{…}` 宏，加载时拆分 |
| `waf` | 信号与决策层：各检测层出信号，按策略统一裁决并给出原因 |
| `json`、`xml`、`multipart` | 请求体解析器，各自只接受一种读法 |
| `sqli`、`xss` | 注入检测器，移植自 libinjection |
| `request` | 请求与响应的数据结构 |
| `tests/ftw` | 核心规则集回归用例的加载器（仅测试用） |

`names` 与 `variables` / `operator` / `transform` 是两张不同的表：前者是「语言里有这个名字」，后者是「引擎能执行它」。差集就是加载报告里的「未实现」。

| Module | Responsibility |
|---|---|
| `seclang/lexer` | Line continuation, comments, tokenising, quoting |
| `seclang/parser` | Directives, variable lists, operators, action lists; produces the syntax tree and diagnostics |
| `seclang/names` | Every name the language defines (variables, operators, actions, transformations, directives) |
| `ruleset` | Compilation: syntax tree → executable rule set; the load report |
| `transaction` | Evaluation: phases, chains, jumps, actions, the verdict |
| `variables` | The table of variables the engine can supply |
| `operator` | Compiling and evaluating operators |
| `transform` | Transformations |
| `template` | `%{…}` macros, split at load time |
| `waf` | Signals and the decision layer: detection layers report signals, and one verdict is reached by policy, with its reasons |
| `json`, `xml`, `multipart` | Body parsers, each accepting one reading only |
| `sqli`, `xss` | Injection detectors, ported from libinjection |
| `request` | The request and response data structures |
| `tests/ftw` | Loader for the Core Rule Set regression cases (test-only) |

`names` and `variables` / `operator` / `transform` are two different tables: the first says "the language has this name", the second says "the engine can execute it". The difference is what the load report lists as not implemented.

---

## 4. 加载 / Loading

加载遵循三条规则，目的都是不让「规则写了」和「规则在生效」悄悄脱节。

**整体失败。** 出现以下任一情况，`compile` 返回错误，不产生规则集，调用方继续用上一版：

- 任何文件有解析诊断（语法错误、不认识的名字、各实现读法不同的写法）；
- 规则 id 重复；
- `skipAfter` 的目标标记不在该规则之后（否则会跳过该阶段剩下的所有规则）；
- `SecDefaultAction` 里有引擎不支持的动作（它会被该阶段之后的每条规则继承）；
- `SecRuleUpdateTargetById` 指向一条不存在的规则。（按标签更新、`SecRuleRemoveById` 没有匹配到规则时目前不报，结果是多查。）

**整条不跑。** 规则用到了引擎还没实现的东西（操作符、变量、转换函数、动作、宏）时，这条规则整条不执行，并连同每一个原因列入 `LoadReport.unsupported`。不部分执行：链少一节会大面积误拦，变量少一个会漏拦，两种都看不出来。它在规则序列里仍占一个位置，所以前面规则的 `skip:N` 计数不变。

**无效指令上报。** 引擎读到但不执行的指令列入 `LoadReport.ignored`。

调用方（控制面或模块）负责决定报告里有内容时是否允许上线；引擎保证的是这份报告完整。

Loading follows three rules, all with the same purpose: "the rule was written" and "the rule is enforced" must not drift apart unnoticed.

**Fail as a whole.** In any of these cases `compile` returns an error and no rule set, and the caller keeps running the previous one:

- any file has parser diagnostics (syntax errors, unknown names, spellings that implementations read differently);
- a rule id is defined twice;
- a `skipAfter` target marker does not come after the rule (the jump would skip the rest of the phase);
- a `SecDefaultAction` carries an action the engine does not support (every later rule of the phase inherits it);
- a `SecRuleUpdateTargetById` names a rule that does not exist. (An update by tag or a `SecRuleRemoveById` that matches no rule is not reported for now; the result is that more is inspected.)

**Leave the rule out whole.** A rule that needs something the engine does not implement yet (an operator, variable, transformation, action or macro) is not executed at all and is listed in `LoadReport.unsupported` with every reason. It is never run in part: a chain missing a link over-blocks widely, a rule missing a variable under-blocks, and neither would show. The rule still occupies its place in the sequence, so `skip:N` on an earlier rule counts the same.

**Report directives without effect.** A directive the engine reads but does not act on is listed in `LoadReport.ignored`.

The caller (control plane or module) decides whether a non-empty report may go into service; what the engine guarantees is that the report is complete.

---

## 5. 编译后的规则 / Compiled rules

规则集是一个有序序列，元素有三种：可执行规则、不可执行规则的占位、标记（`SecMarker`）。顺序就是文件顺序；阶段是每条规则的属性，求值时按阶段过滤，同阶段内保持文件顺序。

一条规则由一个或多个「节」组成（链头加上后面的链节），每节有：

- 要检查的变量与要排除的变量；
- 操作符（`SecAction` 没有，恒命中）；
- 转换函数列表（从该阶段的默认动作继承，`t:none` 清空）；
- 命中即生效的动作：`setvar`、`ctl`；
- `multiMatch` 标志。

整条规则命中后才生效的属性只在链头上：阻断动作、状态码、`skip` / `skipAfter`、消息、日志数据、严重级别、标签、是否记录。`block` 在编译时解析为该阶段默认动作里的阻断方式。

A rule set is one ordered sequence of three kinds of item: executable rules, placeholders for rules that cannot run, and markers (`SecMarker`). The order is file order; the phase is a property of each rule, filtered on at evaluation time, with file order kept inside a phase.

A rule consists of one or more links (the head and the rules chained after it). Each link has:

- the variables to inspect and the variables to exclude;
- an operator (`SecAction` has none and always matches);
- a list of transformations (inherited from the phase's default action, cleared by `t:none`);
- the actions that take effect as soon as the link matches: `setvar` and `ctl`;
- the `multiMatch` flag.

The properties that take effect only when the whole rule matches live on the head: the disruptive action, the status code, `skip` / `skipAfter`, message, log data, severity, tags and whether to log. `block` is resolved at compile time to the disruptive action of the phase's default.

---

## 6. 求值 / Evaluation

五个阶段都执行：1（请求头）、2（请求体）在请求到达时，3（响应头）、4（响应体）在响应到达时，5（日志）最后总是执行一次，它只记录、不能拦截。请求与响应共用一份事务状态，请求阶段设置的变量在响应阶段仍然有效。调用方先对请求求裁决，再把响应交进来；接口用类型保证这个顺序且各只调一次。每个阶段按顺序走一遍规则序列：

1. 遇到标记：如果正在 `skipAfter` 到这个标记，结束跳转。
2. 不属于当前阶段的规则跳过；正在跳转或 `skip` 计数未归零时跳过。
3. 被配置（`SecRuleRemoveById`）或本请求（`ctl:ruleRemoveById` / `ByTag`）移除的规则跳过。
4. 逐节求值，全部命中才算规则命中。对每一节：
   - 收集变量的值，去掉被排除的成员；`&VAR` 取数量；
   - 依次应用转换函数（`multiMatch` 时原值和每个发生变化的中间值都测）；
   - 用操作符测试；命中的值记入 `MATCHED_VAR` 等，并立即执行本节的 `setvar` 与 `ctl`。
5. 规则命中后：记录命中；按引擎模式处理阻断动作；设置 `skip` / `skipAfter`。

引擎模式：

| 模式 | 行为 |
|---|---|
| On | `deny` / `drop` 中断请求并返回状态码；`allow` 按范围结束求值 |
| DetectionOnly | 规则照常执行并记录；不中断，`allow` 也不生效，保证所有本该命中的都被记录 |
| Off | 不求值 |

模式可以在配置里设（`SecRuleEngine`），也可以被规则对单个请求修改（`ctl:ruleEngine`）。

记分（核心规则集的工作方式）不需要专门的机制：检测规则用 `setvar` 给 `TX` 变量加分，一条靠后的规则比较总分与阈值并 `deny`。

这也意味着拦截是由一串不看请求、只读写 `TX` 变量的规则拼出来的。引擎把这类规则叫**控制规则**（按规则的写法判断：只测 `TX` 变量或不测任何东西的就算，所以也会把个别只读变量的检测规则算进去），并让三种本来看不出来的情况出信号：

| 情况 | 信号 |
|---|---|
| 策略排除了一条控制规则（例如累加分数的那几条），拦截随之失效 | `control-rule-excluded` |
| 策略按目标排除（`excluded_targets`）落在执行拦截的规则或带 `ctl` 的规则上 | `steering-rule-target-excluded` |
| 策略给的变量被规则文件里一条无条件的 `SecAction` 每次覆盖，策略的值从不生效 | `policy-variable-overridden` |
| 一条规则用 `ctl:ruleEngine=DetectionOnly` 把这一个请求降成只检测（观测模式下同样报） | `detection-only-by-rule` |

`RuleSet::inventory()` 列出每条规则的编号、阶段、标签、严重度，以及它能否结束请求、是不是控制规则、是否被移除，供管理策略的一方在下发前校验排除项。

`ctl:requestBodyProcessor=URLENCODED` 会被执行：类型不选中任何解析器的请求体在请求头阶段之后按表单重读，字段成为参数，不再算「未解析」。**与 ModSecurity 不同**：这样的请求体里只要有 `{` 或 `[`，就按 JSON 读（参数名 `json.…`，`REQBODY_PROCESSOR` 为 `JSON`，解析成功后原始请求体不再交给规则，同 `application/json`），出信号 `body-read-as-json`，而不是按表单切开：浏览器的信标常以 `text/plain` 发 JSON，后端按 JSON 解析，按表单切开时 JSON 转义会把攻击藏起来（审查实测）。严格解析不了的（嵌套过深、非法 UTF-8、末尾逗号、注释、文档前多出的字节等）判为畸形、拦截，同 `application/json`。之所以看「有没有括号」而不是「是否以括号开头」：后端的宽松解析器会跳过标准之外的前缀（注释、各种空白、`)]}'`），按开头判断总能被绕过（审查实测）。没有括号、但本身就是一个合法 JSON 字符串的请求体（`"1'\tor\t…"`）也按 JSON 读。其余的照旧按表单读，不拦：带引号的普通文本很常见。**仍会漏的**：在顶层 JSON 字符串前面加上宽松解析器会跳过的前缀，这里按表单读，转义不还原。后端若把带括号的请求体按表单读，看到的参数名与这里不同；参数值规则看到的是 JSON 值里的原文，没有 URL 解码，靠规则自己的 `t:urlDecodeUni` 才看得到解码后的内容，只读 `REQUEST_BODY` 的规则（如 931110）看不到能解析的 JSON 请求体，同 `application/json`。请求体被截断时，按上面的规矩读的是前缀：在 `truncated_body inspect_prefix` 下，前缀恰为合法 JSON 或前缀里没有括号（例如一长串空白）都会放行，后面没被检查的部分可能是一份 JSON 文档；`application/json` 下截断即判畸形。核心规则集用它（设置 `tx.enforce_bodyproc_urlencoded=1`）让纯文本之类的请求体也过攻击规则；这个开关不看类型：所有不解析的请求体都会按下面的规矩重读，不带括号的按表单读、不再被拦，二进制请求体里几乎总有 `{` 或 `[` 字节，会被判为畸形而拦截。所以网关自带的 `mxwaf-defaults.conf` 只对 `text/plain` 这样做。有自己类型的请求体不受影响，类型有歧义的仍是错误。重读后出一个不拦截的信号 `body-read-as-form`：按表单切开不等于按后端的真实格式解析过，后端若把它当 JSON 读，检测会比 `application/json` 弱（审查实测：一个 XSS 载荷少命中几条规则，仍被拦；另一次审查实测，用 JSON 转义写的 SQL 注入按表单读时一条规则都不命中，后端若按 JSON 解析就是漏检）。

All five phases run: 1 (request headers) and 2 (request body) when the request arrives, 3 (response headers) and 4 (response body) when the response does, and 5 (logging) once at the end, always; it records and cannot block. Request and response share one transaction, so a variable set in a request phase is still there in a response phase. The caller first gets the verdict on the request and then hands in the response; the interface enforces that order, and one call each, through types. Each phase walks the rule sequence in order:

1. At a marker: if a `skipAfter` to this marker is in progress, the jump ends.
2. A rule of another phase is skipped; so is any rule while a jump is in progress or a `skip` count is not yet zero.
3. A rule removed by configuration (`SecRuleRemoveById`) or for this request (`ctl:ruleRemoveById` / `ByTag`) is skipped.
4. The links are evaluated in order, and the rule matches only if all of them do. For each link:
   - the values of the variables are collected and excluded members dropped; `&VAR` yields a count;
   - the transformations are applied in order (with `multiMatch`, the original and every intermediate form that differs are tested as well);
   - the operator is applied; a value that matches is recorded as `MATCHED_VAR` and friends, and the link's `setvar` and `ctl` actions run at once.
5. When the rule matches: the match is recorded; the disruptive action is handled according to the engine mode; `skip` / `skipAfter` take effect.

Engine modes:

| Mode | Behaviour |
|---|---|
| On | `deny` / `drop` interrupt the request with the status code; `allow` ends evaluation within its scope |
| DetectionOnly | Rules run and matches are recorded; nothing interrupts, and `allow` is not honoured either, so that everything that would have matched is recorded |
| Off | Nothing is evaluated |

The mode is set in configuration (`SecRuleEngine`) and can be changed for one request by a rule (`ctl:ruleEngine`).

Anomaly scoring (how the Core Rule Set works) needs no dedicated mechanism: detection rules add to a `TX` variable with `setvar`, and a later rule compares the total with a threshold and denies.

It also means that blocking is put together from a chain of rules that look at nothing in the request and only read and write `TX` variables. The engine calls these **control rules** (judged from a rule's form: one that tests only `TX` variables, or nothing, counts, so a few detection rules that only read variables count as well), and reports three situations that would otherwise not show:

| Situation | Signal |
|---|---|
| The policy excludes a control rule (the ones that add up the score, say), and blocking stops with it | `control-rule-excluded` |
| A target exclusion of the policy (`excluded_targets`) falls on a rule that blocks or carries a `ctl` action | `steering-rule-target-excluded` |
| A variable the policy sets is overwritten on every request by an unconditional `SecAction` in the rule files, so the policy's value never takes effect | `policy-variable-overridden` |
| A rule turns this one request to detection only with `ctl:ruleEngine=DetectionOnly` (reported in observe mode too) | `detection-only-by-rule` |

`RuleSet::inventory()` lists every rule's id, phase, tags and severity, and whether it can end a request, is a control rule, or was removed, so that whoever manages policies can check exclusions before handing them out.

`ctl:requestBodyProcessor=URLENCODED` is carried out: a body whose type selects no parser is re-read as a form after the header phase, its fields become arguments, and it no longer counts as unparsed. **Unlike ModSecurity**: when such a body holds a `{` or `[` anywhere, it is read as JSON (arguments named `json.…`, `REQBODY_PROCESSOR` is `JSON`, and once it parses the raw body is no longer given to rules, as under `application/json`) with the signal `body-read-as-json`, not cut as a form: browsers send beacons as JSON under `text/plain`, backends parse them as JSON, and cut as a form, JSON escapes hide an attack (measured in review). One that does not parse strictly (nested too deep, invalid UTF-8, a trailing comma, comments, bytes in front of the document and the like) is malformed and blocked, as under `application/json`. The test is whether a bracket is there, not whether the body starts with one, because lenient parsers in backends skip prefixes the standard does not allow (comments, other blanks, `)]}'`), and a test on the first byte can always be got round (measured in review). A body without a bracket that is a valid JSON string as it stands (`"1'\tor\t…"`) is read as JSON too. Anything else is still read as a form and not refused: ordinary text with quotes is common. **Still missed**: a top-level JSON string with a prefix in front that lenient parsers skip is read as a form here, its escapes not undone. A backend that reads a body with brackets as a form sees other argument names than here; the rules see JSON values as written, not URL-decoded, and see them decoded only through their own `t:urlDecodeUni`, and rules that read only `REQUEST_BODY` (such as 931110) do not see a JSON body that parses, as under `application/json`. When the body is cut short, it is the prefix that is read by these rules: under `truncated_body inspect_prefix`, a prefix that happens to be valid JSON, or one with no bracket at all (a long run of blanks, say), passes, and the uninspected rest may be a JSON document; under `application/json` being cut short is itself malformed. The Core Rule Set uses it (by setting `tx.enforce_bodyproc_urlencoded=1`) to put bodies such as plain text through the attack rules; that switch does not look at the type: every body not parsed is re-read by the rules below, so one without a bracket is read as a form and no longer refused, and a binary body, which nearly always holds a `{` or `[` byte, is malformed and blocked. That is why the gateway's own `mxwaf-defaults.conf` does it for `text/plain` only. A body with a type of its own is unaffected, and an ambiguous declaration stays an error. After the re-read a non-blocking signal `body-read-as-form` is reported: cutting a body at `&` and `=` is not parsing it in the format the backend reads, and if the backend reads it as JSON, detection is weaker than under `application/json` (measured in review: one XSS payload matches fewer rules and is still blocked; in a later review, an SQL injection written with JSON escapes matches no rule at all when read as a form, which is a miss if the backend parses it as JSON).

---

## 7. 值与变量 / Values and variables

所有值都是字节串，不是字符串。请求里的每个字节都由攻击者决定，有损的字符串转换会让字节级检查（空字节、非法 UTF-8、字节范围）失真。

请求进入引擎时不做任何规范化；解码由规则通过转换函数自己决定。引擎只做规则语言定义里的那一次拆分：

- 请求目标在第一个 `?` 处分成路径和查询串；
- 查询串与表单请求体按 `&` 和 `=` 拆成参数，各做一次 URL 解码；
- `Cookie` 头按 `;` 拆开，不解码。

目前能提供的变量：`ARGS`、`ARGS_GET`、`ARGS_POST` 及它们的 `_NAMES`，`ARGS_COMBINED_SIZE`，`REQUEST_HEADERS`、`REQUEST_COOKIES` 及 `_NAMES`，`REQUEST_METHOD`、`REQUEST_URI`、`REQUEST_URI_RAW`、`REQUEST_FILENAME`、`REQUEST_BASENAME`、`REQUEST_LINE`、`REQUEST_PROTOCOL`、`QUERY_STRING`、`REQUEST_BODY`、`REQUEST_BODY_LENGTH`、`REMOTE_ADDR`、`TX`、`MATCHED_VAR`、`MATCHED_VAR_NAME`、`MATCHED_VARS`、`MATCHED_VARS_NAMES`。

请求体按 `Content-Type` 的媒体类型（分号之前的部分，整体比较）选择解析器：表单、JSON（`application/json`、`application/…+json`）、XML（`text/xml`、`application/xml`、`application/…+xml`）、`multipart/form-data`。JSON 的每个值、multipart 的每个普通字段成为参数；XML 的全部文本与全部属性值分别由 `XML:/*` 与 `XML://@*` 提供；multipart 里带文件名的分段只提供字段名、文件名与大小，内容不检查。三个解析器都只接受一种读法：凡是真实的解析器可能读出不同结果的写法（不合标准的 JSON、带内部子集的 XML 文档类型、混用换行或参数写法宽松的 multipart）一律报「请求体格式错误」，不猜。结构化的请求体被解析之后，`REQUEST_BODY` 为空，规则看到的是值而不是标记；解析失败或类型不认识时，原始字节仍然提供。类型不认识时标出「请求体未被解析」，调用方据此知道「没有规则命中」不等于「请求体检查过了」。类型声明有两种读法（多个 `Content-Type` 头、引号外有逗号）或结构化请求体被截断时，按「请求体格式错误」处理，不归入未解析。只有一个声明、只是写得不规范（带空白、整体加引号、缺子类型、为空）的，选不中解析器，按未解析处理。`text/json` 也按 JSON 解析。

Every value is a byte string, not a text string. An attacker chooses every byte of a request, and a lossy conversion to text would distort byte-level checks (null bytes, invalid UTF-8, byte ranges).

Nothing is normalised when a request enters the engine; decoding is up to the rules, through transformations. The engine performs only the one split that the rule language defines:

- the request target is split into path and query string at the first `?`;
- the query string and a form body are split into arguments on `&` and `=`, each URL-decoded once;
- the `Cookie` header is split on `;` and not decoded.

Variables available today: `ARGS`, `ARGS_GET`, `ARGS_POST` and their `_NAMES`, `ARGS_COMBINED_SIZE`, `REQUEST_HEADERS`, `REQUEST_COOKIES` and their `_NAMES`, `REQUEST_METHOD`, `REQUEST_URI`, `REQUEST_URI_RAW`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `REQUEST_LINE`, `REQUEST_PROTOCOL`, `QUERY_STRING`, `REQUEST_BODY`, `REQUEST_BODY_LENGTH`, `REMOTE_ADDR`, `TX`, `MATCHED_VAR`, `MATCHED_VAR_NAME`, `MATCHED_VARS`, `MATCHED_VARS_NAMES`.

The parser for a body is chosen by the media type of `Content-Type` (the part before any semicolon, compared whole): forms, JSON (`application/json`, `application/…+json`), XML (`text/xml`, `application/xml`, `application/…+xml`) and `multipart/form-data`. Every JSON value and every ordinary multipart field becomes an argument; all text and all attribute values of an XML document are offered as `XML:/*` and `XML://@*`; a multipart part with a file name offers its field name, file name and size only, its content is not inspected. All three parsers accept one reading: whatever a real parser might read differently (JSON outside the standard, an XML document type with an internal subset, multipart with mixed line breaks or lenient parameter spellings) is reported as a malformed body rather than guessed at. Once a structured body has been parsed, `REQUEST_BODY` is empty and rules see values, not markup; when parsing fails or the type is unknown, the raw bytes are still offered. An unknown type is flagged as "body not parsed", so the caller knows that "no rule matched" does not mean "the body was inspected". A type declaration with two readings (several `Content-Type` headers, a comma outside quotes) and a structured body that was cut short count as "body malformed", not as unparsed. A single declaration that is merely badly written (blanks, quoted as a whole, no subtype, empty) selects no parser and counts as unparsed. `text/json` is parsed as JSON too.

---

## 8. 操作符、转换函数、动作 / Operators, transformations, actions

**操作符（20 个）**：`detectSQLi`、`detectXSS`、`rx`、`eq` `ge` `gt` `le` `lt`、`streq` `contains` `beginsWith` `endsWith` `within`、`pm` `pmFromFile`、`ipMatch`、`validateByteRange` `validateUrlEncoding` `validateUtf8Encoding`、`unconditionalMatch` `noMatch`。数值比较按 C 的 `atoi` 读数（非数字当 0，溢出饱和）。`pmFromFile` 的文件内容由调用方提供；文件缺失或为空时规则报为不可执行，而不是「永不命中」。

正则用线性时间的引擎，按字节匹配：匹配耗时不随构造的输入爆炸，也不要求值是合法的 UTF-8。代价是没有前后向断言与反向引用；用到它们或占有量词的模式在加载时报出，规则不执行。模式按 PCRE 的字节模式书写；已知与 PCRE 含义不同却能编译通过的写法（`\<`、类内的 `[` 与 `&&`、`\v`、`(?x)`、非 ASCII 字面量等）同样在加载时拒绝，清单来自与 PCRE2 的实测对比。`^` 与 `$` 的含义按用途取：表示「这个值没问题」的地方（取反的 `@rx`、排除用的选择器）只在值的两端成立，否则 `!@rx ^[a-z]+$` 加一个换行就能绕过；表示「发现了东西」的地方（正向的 `@rx`、选取用的选择器）在每个换行处也成立，否则 `@rx \.php$` 会漏掉后面跟了换行的 `shell.php`。两种取法都保证加换行只会查得更多。`capture` 把匹配结果存进 `TX:0` 到 `TX:9`，并清掉本次没用到的槽位；不带 `capture` 的规则不会清，仍能读到上一次捕获的值。集合成员可以用正则选择（`ARGS:/^id_/`）。

`detectSQLi` 与 `detectXSS` 是 libinjection（v4.0.0，BSD-3-Clause）的忠实移植：前者把值当 SQL 分词、折叠成指纹再查表，后者把值当 HTML 在五种上下文里分词。移植保留了原版的怪癖，因为规则是对着原版调的；原版自带的语料全部一致，并各做了数百万例与原版的差分。有一处有意的偏离：原版在 C 的 `char` 有符号的平台上读到 0xFF 字节就停止读属性，浏览器不会，所以含该字节的值会再判一次。

**转换函数（25 个）**：`lowercase` `uppercase`、`urlDecode` `urlDecodeUni`、`htmlEntityDecode`、`jsDecode`、`cssDecode`、`escapeSeqDecode`、`utf8toUnicode`、`base64Decode`、`cmdLine`、`normalizePath` `normalizePathWin`（及 `normalise` 拼写）、`replaceComments` `removeCommentsChar`、`removeNulls` `replaceNulls`、`removeWhitespace` `compressWhitespace`、`trim` `trimLeft` `trimRight`、`length`、`hexEncode`。每个都按 ModSecurity 参考手册的描述实现；手册没写明的边界情况在代码里注明了取舍，属于第 11 节的未验证项。不做的：`sha1`、`md5`（不自己实现哈希算法，需要时引入成熟的库）。

**动作**：`id` `phase` `chain`、`pass` `block` `deny` `drop` `allow`、`status`、`skip` `skipAfter`、`setvar`（仅 `TX`）、`ctl`（`ruleEngine`、`ruleRemoveById`、`ruleRemoveByTag`、`ruleRemoveTargetById`、`ruleRemoveTargetByTag`）、`t`、`multiMatch`、`msg` `logdata` `severity` `tag`、`log` `nolog`。审计日志相关的动作与元数据被接受但不产生效果，因为审计日志还不存在。

**宏**：`%{TX.name}`、`%{MATCHED_VAR}`、`%{RULE.id}` 以及第 7 节的任一变量。引用引擎没有的变量时，规则报为不可执行。引用一个没有任何规则设置过的 `TX` 成员则查不出来，运行时展开为空。

**Operators (20)**: `detectSQLi`, `detectXSS`, `rx`, `eq` `ge` `gt` `le` `lt`, `streq` `contains` `beginsWith` `endsWith` `within`, `pm` `pmFromFile`, `ipMatch`, `validateByteRange` `validateUrlEncoding` `validateUtf8Encoding`, `unconditionalMatch` `noMatch`. Numeric comparison reads numbers the way C `atoi` does (non-numeric is 0, overflow saturates). The file behind `pmFromFile` is supplied by the caller; if it is missing or empty the rule is reported as not executable rather than loaded as "never matches".

Regular expressions run on a linear-time engine and match bytes: matching time cannot blow up on crafted input, and values need not be valid UTF-8. The price is that look-around and back-references do not exist; a pattern that uses them, or a possessive quantifier, is reported at load time and the rule does not run. Patterns are written for PCRE in byte mode; constructs known to compile here with a different meaning than in PCRE (`\<`, `[` and `&&` inside a class, `\v`, `(?x)`, non-ASCII literals and others) are refused at load time as well, the list coming from measured comparison against PCRE2. What `^` and `$` mean depends on the use. Where a match says "this value is fine" (a negated `@rx`, a selector that excludes) they hold only at the two ends of the value; otherwise `!@rx ^[a-z]+$` could be evaded by adding a line break. Where a match says "found something" (a detecting `@rx`, a selector that includes) they also hold at every line break; otherwise `@rx \.php$` would miss `shell.php` followed by a line break. Either way an added line break can only make more be inspected. `capture` stores the match in `TX:0` to `TX:9` and clears the slots it did not use; a rule without `capture` clears nothing and can still read what was captured last. Members of a collection can be selected by pattern (`ARGS:/^id_/`).

`detectSQLi` and `detectXSS` are faithful ports of libinjection (v4.0.0, BSD-3-Clause): the first tokenises a value as SQL, folds it into a fingerprint and looks that up; the second tokenises a value as HTML in five contexts. The ports keep the original's quirks, since rules are tuned against it; the original's own corpora all agree, and each was compared with the original on millions of differential cases. One divergence is deliberate: where C `char` is signed the original stops reading attributes at a 0xFF byte, which a browser does not, so a value holding that byte is tested once more.

**Transformations (25)**: `lowercase` `uppercase`, `urlDecode` `urlDecodeUni`, `htmlEntityDecode`, `jsDecode`, `cssDecode`, `escapeSeqDecode`, `utf8toUnicode`, `base64Decode`, `cmdLine`, `normalizePath` `normalizePathWin` (and the `normalise` spellings), `replaceComments` `removeCommentsChar`, `removeNulls` `replaceNulls`, `removeWhitespace` `compressWhitespace`, `trim` `trimLeft` `trimRight`, `length`, `hexEncode`. Each follows the description in the ModSecurity reference manual; where the manual leaves an edge open, the choice is noted in the code and counts among the unverified items of section 11. Not provided: `sha1` and `md5` (hash algorithms are not implemented in-house; a mature library is brought in when they are needed).

**Actions**: `id` `phase` `chain`, `pass` `block` `deny` `drop` `allow`, `status`, `skip` `skipAfter`, `setvar` (`TX` only), `ctl` (`ruleEngine`, `ruleRemoveById`, `ruleRemoveByTag`, `ruleRemoveTargetById`, `ruleRemoveTargetByTag`), `t`, `multiMatch`, `msg` `logdata` `severity` `tag`, `log` `nolog`. Audit-log actions and metadata are accepted without effect, because the audit log does not exist yet.

**Macros**: `%{TX.name}`, `%{MATCHED_VAR}`, `%{RULE.id}` and any variable from section 7. A macro naming a variable the engine does not have makes the rule not executable. A `TX` member that no rule ever sets is not detected; it expands to nothing at run time.

---

## 9. 现在能跑多少 / What runs today

用固定版本的核心规则集（v4.30.0，628 条规则）度量。数字都在测试里精确断言，变动必须手工改测试。

| | 数量 |
|---|---|
| 能执行的规则 | 626 |
| 不能执行的规则 | 2 |
| 没生效的指令 | 0 |

不能执行的 2 条用到了 `sha1` 转换、`initcol` 动作与 `UNIQUE_ID` 变量。

**规则集自带的回归用例**（5231 个，`tests/crs_regression.rs`）按上游自己的测试配置运行：全部严格度、只检测。每个用例是一个请求加上「哪些规则应当命中、哪些不应当」。

| | 用例数 |
|---|---|
| 通过 | 5182 |
| 未通过 | 0 |
| 规则行为与用例一致，但引擎自身会拒绝这个请求 | 21 |
| 不适用 | 28 |

- 通过率 100%，分母是 5182：单列的 21 例与不适用的 28 例不在其中，见下两条。未通过清单 `tests/crs_regression_failures.txt` 现在是空的；测试按这份清单双向精确比对，通过率只能通过修改它变化。
- 单列的 21 例里，7 例的请求体不合它声明的格式，14 例是引擎不解析的类型。规则的行为与用例一致，但引擎另外出了自己的信号，路由配回拒绝时会拦。它们既不算通过也不算失败。三个数（5182、21、28）在测试里有断言。
- 不适用的 28 例取决于引擎前面的 HTTP 服务器（它返回的状态码、它在规则运行前就拒绝的请求），要等接入 Envoy 后对整个网关测试。

这是直接调用引擎测出的，不是用上游的测试工具对着整个网关测的；它衡量的是引擎执行规则的行为与规则作者的预期是否一致，不是攻击检出率，也不包含对正常流量的误报率。

Measured against the pinned Core Rule Set (v4.30.0, 628 rules). Every figure is asserted exactly in a test and can only change by editing the test.

| | Count |
|---|---|
| Rules that run | 626 |
| Rules that do not run | 2 |
| Directives without effect | 0 |

The 2 that do not run use the `sha1` transformation, the `initcol` action and the `UNIQUE_ID` variable.

**The rule set's own regression cases** (5231, `tests/crs_regression.rs`) run with upstream's own test settings: every paranoia level, detection only. Each case is a request together with which rules must match and which must not.

| | Cases |
|---|---|
| Pass | 5182 |
| Fail | 0 |
| The rules agree with the case, but the engine itself rejects the request | 21 |
| Not applicable | 28 |

- The pass rate is 100% of 5182: the 21 counted separately and the 28 not applicable are outside it, see the next two items. The list of failing cases, `tests/crs_regression_failures.txt`, is now empty; the test compares that list exactly in both directions, so the pass rate can only change by editing it.
- Of the 21 counted separately, 7 have a body that is not valid in the format it declares and 14 a body of a type the engine does not parse. The rules behave as the case expects, but the engine reports a signal of its own as well and blocks under the default policy. They count neither as passes nor as failures. The three numbers (5182, 21, 28) are asserted by the test.
- The 28 that are not applicable depend on the HTTP server in front of the engine (a status code it returns, a request it refuses before any rule runs) and wait for testing the whole gateway with Envoy.

This is measured by calling the engine directly, not with upstream's test tool against the whole gateway. It says how closely the engine's execution of the rules agrees with what their authors expect; it is not an attack detection rate, and it says nothing about false positives on legitimate traffic.

---

## 9a. 单请求耗时 / Cost per request

`tests/bench.rs`，不属于闸门，要专门在发布模式下跑（`cargo test --release -p mxwaf-engine --test bench -- --ignored --nocapture`）。单线程、一次一个请求，只测引擎，不含代理。整套规则集 v4.30.0、拦截模式。每个用例先预热 200 次，再跑 2000 次。

2026-10-14，Apple M4 Max，一次运行；机器同时在跑别的工作（负载约 5），数字只作基线：

| 请求 | 1 级 中位数 / p99（微秒） | 4 级 中位数 / p99（微秒） |
|---|---|---|
| GET，无查询串 | 183 / 216 | 298 / 334 |
| GET，5 个查询参数 | 357 / 469 | 629 / 751 |
| GET，SQL 注入 | 262 / 349 | 448 / 585 |
| 表单 POST，20 个字段 × 50 字节 | 1086 / 1297 | 1814 / 2111 |
| JSON POST，20 个字段 × 50 字节 | 1115 / 1329 | 1861 / 2079 |
| JSON POST，100 个字段 × 1 KB | 19968 / 21800 | 29444 / 31440 |

规则集编译约 115 毫秒。

以上是优化前的基线。剖析（macOS 自带的 `sample`）显示，约七成时间花在转换函数和由它带来的内存分配上：同一个值、同一串转换被几百条规则反复计算，同一个变量被几百条规则各取一次。现在一个请求之内：

- 转换结果按「原值 + 整串转换」缓存。哈希键每个进程随机，命中时逐字节比对，不以哈希判等。只缓存 48 字节到 64 KB 的值；每个条目按自身字节加固定开销计费，单个请求最多 4 MB、8192 个条目，超出就照旧现算。`multiMatch` 的规则不走缓存。
- 取值按「变量 + 成员名」在**一个阶段之内**缓存（`TX` 与 `MATCHED_*` 每次重读），每个阶段开始时清空：阶段之间请求可能变（请求头阶段的规则让请求体按表单重读，响应到来），同样计入 4 MB。独立审查用这一条抓到过一次绕过：缓存跨阶段保留时，按表单重读后的参数在请求体阶段看不到。
- 读单个 `TX` 成员改为按名字直接查。
- 每个值的哈希在第一次查缓存时算出、随值保存，同一阶段里后面的规则读到同一份取值缓存时不再重算（大值上哈希曾是头号开销）。`TX`、`MATCHED_*`、按正则选的成员、被排除项过滤出的副本，以及取值缓存超出预算之后，照旧每次重算。

同一台机器上与优化前对比（1 级，中位数，微秒）。「优化前」是 d9ce7df，「优化后」是 7fe8d31，各是一次运行，两次运行之间机器上的其它负载不同：

| 请求 | 优化前 | 优化后 |
|---|---|---|
| GET，无查询串 | 181 | 167 |
| GET，5 个查询参数 | 353 | 300 |
| GET，SQL 注入 | 255 | 218 |
| 表单 POST，20 个字段 × 50 字节 | 1075 | 655 |
| JSON POST，20 个字段 × 50 字节 | 1101 | 680 |
| JSON POST，100 个字段 × 1 KB | 20023 | 6292 |

大请求仍然慢，耗时依旧与参数总量大致成正比。剩下的主要是匹配本身：每条规则把每个参数各扫一遍，100 个 1 KB 的参数乘以读参数的上百条规则（这是按剖析结果的推断，没有逐条计数）。再大幅提速要把多条规则的模式合并成一次扫描。试过缓存转换串的中间结果，收益在噪声范围内，已撤回。与其它引擎在同一台机器上的对比还没有做。

`tests/bench.rs`, not part of the gate, run on purpose in release mode (`cargo test --release -p mxwaf-engine --test bench -- --ignored --nocapture`). One thread, one request at a time, the engine alone without a proxy. The full rule set v4.30.0, block mode. Each case is warmed up 200 times and then run 2000 times.

2026-10-14, Apple M4 Max, one run, with other work running on the machine at the same time (load around 5); the numbers are a baseline only:

| Request | Level 1 median / p99 (µs) | Level 4 median / p99 (µs) |
|---|---|---|
| GET, no query string | 183 / 216 | 298 / 334 |
| GET, 5 query arguments | 357 / 469 | 629 / 751 |
| GET, SQL injection | 262 / 349 | 448 / 585 |
| Form POST, 20 fields × 50 bytes | 1086 / 1297 | 1814 / 2111 |
| JSON POST, 20 fields × 50 bytes | 1115 / 1329 | 1861 / 2079 |
| JSON POST, 100 fields × 1 KB | 19968 / 21800 | 29444 / 31440 |

Compiling the rule set takes about 115 ms.

Those were the figures before optimisation. Profiling (with macOS's own `sample`) showed about seven tenths of the time going to transformations and the allocation they bring: the same value went through the same chain of transformations for hundreds of rules, and hundreds of rules fetched the same variable each for itself. Now, within one request:

- Transformation results are cached by the value and the whole chain. The hash is keyed at random per process, and a hit is confirmed by comparing bytes, never by the hash alone. Only values from 48 bytes to 64 KB are cached; each entry is charged its bytes plus a fixed overhead, at most 4 MB and 8192 entries per request, and past that values are transformed afresh as before. Rules with `multiMatch` do not use the cache.
- Values are cached by variable and member name **within one phase** (`TX` and `MATCHED_*` are read afresh every time) and dropped at the start of each phase, because the request can change between phases (a header-phase rule has the body read as a form; the response arrives); this too counts against 4 MB. An independent review caught a bypass with exactly this: while the cache outlived a phase, arguments read from the body as a form were not seen in the body phase.
- Reading one `TX` member is a lookup by name.
- Each value's hash is worked out the first time the cache is asked about it and kept with the value, so later rules in the phase that get the same cached values do not hash it again (on large values hashing had become the largest cost). `TX`, `MATCHED_*`, members chosen by a pattern, copies filtered by exclusions, and anything past the value cache's budget are still hashed every time.

Compared with the code before optimisation on the same machine (level 1, median, µs). "Before" is d9ce7df and "after" is 7fe8d31, one run each, with different other load on the machine during the two runs:

| Request | Before | After |
|---|---|---|
| GET, no query string | 181 | 167 |
| GET, 5 query arguments | 353 | 300 |
| GET, SQL injection | 255 | 218 |
| Form POST, 20 fields × 50 bytes | 1075 | 655 |
| JSON POST, 20 fields × 50 bytes | 1101 | 680 |
| JSON POST, 100 fields × 1 KB | 20023 | 6292 |

Large requests are still slow; the cost still grows roughly with the total size of the arguments. What remains is mostly matching itself: every rule scans every argument, 100 arguments of 1 KB times the hundred-odd rules that read arguments (an inference from the profile, not a count). A large further gain needs the patterns of many rules merged into one scan. Caching the intermediate results of transformation chains was tried; the gain was within the noise, and it was taken out. No comparison with other engines on the same machine has been made yet.

---

## 10. 还没做的 / Not built yet

| 项 | 说明 |
|---|---|
| 接入 Envoy | 引擎目前只能作为库被调用；进程内模块与外部处理服务都还没有 |
| 上下文层、行为层 | 架构文档第 4a 节的这两层还没有。语义层已有第一版，见 [semantic.md](semantic.md) |
| 请求体的大小上限与流式处理 | 由调用方限制并截断；引擎只知道「被截断了」（见架构文档第 5 节） |
| 资源上限 | 参数个数、嵌套深度、展开体积、multipart 头部有上限；单请求耗时与单个值的大小没有 |
| 性能 | 求值路径上还有可以去掉的内存分配。尚无基准数字 |
| 审计日志与事件输出 | 目前只有返回值里的信号列表 |
| 与参考实现的差分测试、模糊测试 | 未开始（两个移植的检测器各自与原版做过差分） |
| `sha1` 转换、`initcol`、`UNIQUE_ID` | 规则集里 2 条规则在等 |

| Item | Notes |
|---|---|
| Envoy integration | The engine can only be called as a library so far; neither the in-process module nor the external-processing service exists |
| The context and behaviour layers | These two layers of section 4a of the architecture document do not exist yet. The semantic layer has a first version, see [semantic.md](semantic.md) |
| Body size limits and streaming | The caller limits and truncates; the engine only knows that a body was cut short (see section 5 of the architecture document) |
| Resource limits | The number of arguments, nesting depth, flattened size and multipart headers are bounded; per-request time and the size of a single value are not |
| Performance | The evaluation path still has allocations that can go. There are no benchmark figures yet |
| Audit log and event output | For now there is only the list of signals in the return value |
| Differential testing against a reference implementation, fuzzing | Not started (the two ported detectors were each compared with their original) |
| The `sha1` transformation, `initcol`, `UNIQUE_ID` | 2 rules of the rule set wait for them |

---

## 11. 未验证的行为 / Unverified behaviour

下列行为是凭对参考实现的记忆写的，**没有对照它们的源码**。有选择余地时都选了「多查、多拦」的方向。它们要靠回归测试与差分测试确认，确认前不能当作与 ModSecurity 一致。

- 一节规则对每个命中的值各执行一次 `setvar`，所以分数随命中的参数个数增长。
- `ctl:ruleRemoveByTag` 与按标签的目标更新按标签全等匹配，不当作模式。
- 集合成员名（参数名、头名、Cookie 名）比较时不区分 ASCII 大小写。
- `urlDecodeUni` 对 `%uXXXX` 取低字节，并把全角 ASCII 折叠成半角。
- 空白的定义（C 的 `isspace` 加上 0xA0）。
- `REQUEST_URI` 与 `REQUEST_URI_RAW` 都是收到的请求目标原文。
- DetectionOnly 模式下 `allow` 不生效。
- 取反的操作符在变量没有任何值时不命中。
- `ctl` 动作等整条规则（含全部链节）命中后才生效；`setvar` 在所在的链节命中时立即生效。
- 没有值的宏展开为空；不写阶段时为阶段 2；不写 `SecRuleEngine` 时为开启；默认动作是放行、记录、状态码 403。
- 一条规则里写了多个阻断动作时，后写的生效。
- `@within` 是子串语义，空值恒命中；`setvar:tx.a=-5` 是减 5。
- `skip:N` 把不可执行的规则与已移除的规则也计数。
- 模式按「`.` 匹配换行」编译，`^` `$` 按用途取两端或按行（见第 8 节；各实现的编译标志据回忆并不一致，实测与 PCRE2 的 `DOTALL|DOLLAR_ENDONLY`、`DOTALL|MULTILINE` 各有差异，方向都是这里命中更多）；`capture` 用在不捕获的操作符上时清空 `TX:0` 到 `TX:9`。
- 规则文件写了 `SecRuleEngine DetectionOnly` 时，即使策略是拦截也不拦；规则用 `ctl` 把单个请求改成只检测后，之后的阻断只算发现。只检测（规则文件写的或策略是观测）时，规则用 `ctl:ruleEngine=On` 也不能把单个请求切回拦截；ModSecurity 允许这样做（全局只检测、个别路由开拦截），这里不允许，要拦截就把策略设成拦截。
- JSON 请求体展开成参数时，名字是 `json` 加上各级键与数组下标，用点连接；`null` 的值是空串；空对象与空数组也产生一个值为空的参数，使键名可见；落单的代理项转义成 U+FFFD；开头的字节序标记被跳过。
- `REQUEST_FILENAME` 与 `REQUEST_BASENAME` 是做过一次 URL 解码的路径。
- 观测模式下的裁决会按 `allow` 的作用范围推算拦截模式的结果，但拦截模式本不会执行到的规则仍会执行，它们的副作用（移除规则、加分）不回滚。
- Cookie 名两侧的空白被裁掉。
- 转换函数里手册没写明的边界：`htmlEntityDecode` 还解 `&amp;`；`jsDecode` 与 `cssDecode` 对被截断的转义的处理；`utf8toUnicode` 不动四字节序列与非法序列；`normalizePath` 在绝对路径根部丢弃 `..`；`base64Decode` 在第一个非法字符处停止。
- 规则语法层面：双引号参数里的 `\\` 不还原；无引号选择器里出现逗号、空白、引号或非可打印 ASCII 字符一律报诊断，而不是猜测作者意图。

The following behaviour was written from memory of the reference implementations and **has not been checked against their sources**. Where there was a choice, the one that inspects more and blocks more was taken. Regression and differential tests have to confirm each of them; until then none may be assumed to agree with ModSecurity.

- A link runs its `setvar` actions once for every value that matches, so a score grows with the number of matching arguments.
- `ctl:ruleRemoveByTag` and target updates by tag compare tags for equality and do not treat them as patterns.
- Names of collection members (argument, header and cookie names) are compared without regard to ASCII case.
- `urlDecodeUni` keeps the low byte of `%uXXXX` and folds full-width ASCII to plain ASCII.
- The definition of white space (C `isspace` plus 0xA0).
- `REQUEST_URI` and `REQUEST_URI_RAW` are both the request target as received.
- `allow` is not honoured in DetectionOnly mode.
- A negated operator does not match when the variable has no value at all.
- `ctl` actions take effect only once the whole rule (every link of the chain) has matched; `setvar` takes effect as soon as its own link matches.
- A macro with no value expands to nothing; a rule that names no phase is in phase 2; without `SecRuleEngine` the engine is on; the default action is pass, log, status 403.
- When a rule carries several disruptive actions, the last one wins.
- `@within` is a substring test and an empty value always matches; `setvar:tx.a=-5` subtracts 5.
- `skip:N` also counts rules that cannot run and rules that were removed.
- Patterns are compiled so that `.` matches a line break, and `^` `$` hold at the ends only or at line breaks too depending on the use (see section 8; the flags implementations compile with are recalled to differ, and measured against PCRE2 with `DOTALL|DOLLAR_ENDONLY` and with `DOTALL|MULTILINE` the differences all go towards matching more here); `capture` on an operator that captures nothing clears `TX:0` to `TX:9`.
- When the rule files say `SecRuleEngine DetectionOnly`, nothing is blocked even under a blocking policy; after a rule has switched one request to detection only with `ctl`, later denials are findings only. Under detection only (asked for by the rule files or by an observing policy), a rule cannot switch one request back to blocking with `ctl:ruleEngine=On`; ModSecurity allows it (detection only overall, blocking for a few routes), this engine does not: to block, set the policy to block.
- When a JSON body is flattened into arguments, a name is `json` followed by the keys and array indexes on the way, joined with dots; the value of `null` is the empty string; an empty object or array also yields one argument with an empty value, so that its key is visible; an escaped surrogate half on its own becomes U+FFFD; a leading byte-order mark is skipped.
- `REQUEST_FILENAME` and `REQUEST_BASENAME` are the path URL-decoded once.
- In observe mode the verdict works out what block mode would do from the reach of each `allow`, but rules that block mode would never have reached still run, and their side effects (removed rules, added scores) are not undone.
- White space around a cookie name is trimmed.
- Edges of transformations that the manual leaves open: `htmlEntityDecode` also decodes `&amp;`; how `jsDecode` and `cssDecode` treat an escape that is cut short; `utf8toUnicode` leaves four-byte and invalid sequences alone; `normalizePath` drops `..` at the root of an absolute path; `base64Decode` stops at the first invalid character.
- At the syntax level: `\\` inside a double-quoted argument is kept as written; a comma, blank, quote or non-printable-ASCII character in an unquoted selector is reported rather than interpreted.

---

## 12. 测试 / Testing

- **单元测试**：每个操作符、转换函数、宏、解析规则，都有应命中和不应命中两个方向。
- **端到端测试**（`tests/engine.rs`）：规则文本进、请求进、裁决出；每个性质配一个最接近的反例。
- **规则集加载测试**（`tests/crs_load.rs`）：第 9 节的数字与两条端到端请求。
- **规则集解析测试**（`tests/crs_parse.rs`）：整套规则集零诊断，各类指令数量精确断言。
- **回归用例加载测试**（`tests/crs_ftw_load.rs`）：5231 个用例全部能读，字段数量精确断言。
- **规则集回归测试**（`tests/crs_regression.rs`）：见第 9 节。
- **检测器一致性测试**（`tests/libinjection_sqli.rs`、`tests/libinjection_xss.rs`）：原版自带的分词、折叠、判定语料逐个比对；原版的攻击样本与误报样本，例外集合与原版完全相同。

测试语料缺失时测试失败而不是跳过：被跳过的一致性测试看起来和通过的一模一样。

- **Unit tests**: every operator, transformation, macro and parsing rule, in both directions — what must match and what must not.
- **End-to-end tests** (`tests/engine.rs`): rule text in, a request in, a verdict out; each property comes with its nearest counter-example.
- **Rule-set load test** (`tests/crs_load.rs`): the figures of section 9 and the two end-to-end requests.
- **Rule-set parse test** (`tests/crs_parse.rs`): the whole rule set parses without a diagnostic, with exact counts for each kind of directive.
- **Regression-case load test** (`tests/crs_ftw_load.rs`): all 5231 cases load, with exact counts for each field.
- **Rule-set regression test** (`tests/crs_regression.rs`): see section 9.
- **Detector conformance tests** (`tests/libinjection_sqli.rs`, `tests/libinjection_xss.rs`): the original's own token, folding and verdict corpora compared one by one; the original's attack and false-positive samples, with exactly the same set of exceptions as the original.

A missing corpus fails the tests instead of skipping them: a skipped conformance test looks exactly like a passing one.
