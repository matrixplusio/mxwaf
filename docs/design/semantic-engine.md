# 语义检测引擎（目标设计）/ The semantic detection engine (target design)

每一节先中文、后英文，内容一致。这是目标设计，**还没有实现**（第 6、7 节标「现状」的除外）；现在的语义层见 [semantic.md](semantic.md)。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. This is a target design and **is not built yet** (except what sections 6 and 7 mark as "today"); the semantic layer as it stands is described in [semantic.md](semantic.md). Anything not actually verified is marked "unverified".

---

## 1. 目标 / Goal

检测不再依赖规则集。每个值按「词法分析 → 语法分析 → 语义分析 → 威胁模型匹配」走一遍，回答一个问题：这个值交给某种解释器，会做什么事；做的事是不是攻击。出厂默认不带 OWASP 核心规则集（CRS）。

规则引擎保留，用途改为自定义规则与虚拟补丁。SecLang 兼容不变，用户仍可自己加载 CRS。

迁移按攻击类别逐类进行。某一类的语义检测单独达到验收标准（第 9 节），才关掉 CRS 里对应的规则。全部类别都过门以后，出厂默认才去掉 CRS。迁移过程中防护不下降。

Detection stops depending on a rule set. Every value goes through lexing, parsing, semantic analysis and threat-model matching to answer one question: what would this value do if it reached an interpreter, and is that an attack. By default, the product ships without the OWASP Core Rule Set (CRS).

The rule engine stays, for custom rules and virtual patches. SecLang compatibility is unchanged, and users can still load CRS themselves.

The move happens one attack category at a time. A category's CRS rules are switched off only when semantic detection alone meets the acceptance criteria for it (section 9). The product ships without CRS by default only after every category has passed. Protection does not drop along the way.

---

## 2. 为什么 / Why

规则看的是写法：一条正则认一种拼写，攻击者换一种拼写就要再加一条，正常文字碰巧长得像，就会误报。规则集靠累计分数来平衡这两头，所以一条规则单独命中常常不够拦，几条规则在同一个正常值上一起命中又会误拦。

语义分析看的是效果。`in stock or backorder` 和 `' or 1=1` 在语法上都是条件。区别在于前者放进查询里什么也不改变，后者闭合了字符串并让条件恒真。按效果判断，同一种效果的不同写法是同一个发现；不产生效果的文字，无论长得多像攻击，都不是发现。

这里说的是方向，不是保证。它能不能在真实流量上同时做到检出不降、误报更低，要靠第 10 节的评测来证明，现在**未验证**。

Rules look at spelling. One pattern matches one way of writing an attack: a new spelling needs one more rule, and ordinary text that happens to look alike raises a false positive. The rule set balances the two with a cumulative score. So one rule matching on its own is often not enough to block, while several rules matching together on one ordinary value block it wrongly.

Semantic analysis looks at effect. `in stock or backorder` and `' or 1=1` are both conditions in grammar. The difference is that the first changes nothing in the query it lands in, while the second closes a string and makes the condition always true. Judged by effect, different spellings of the same effect are one finding. Text that does nothing is not a finding, however much it looks like an attack.

This is a direction, not a guarantee. Whether it keeps detection and lowers false positives on real traffic at the same time has to be shown by the evaluation in section 10. It is **unverified** today.

---

## 3. 流程 / The pipeline

```
值 ─> 解码 ─> 落点假设 ─> 词法 ─> 语法 ─> 语义（效果）─> 威胁模型 ─> 发现 ─> 决策层
value  decode  readings    lex     parse   semantics      threat      finding  decision
                                           (effects)      model
```

1. **取值**：从请求里取出要看的值，每个值带位置（第 4 节）。
2. **解码**：逐轮还原编码，直到不再变化，轮数有上限。每一轮的结果都往下走。
3. **落点假设**：应用把值放进哪里不知道，所以每种语言都列出值可能落进去的几个位置。比如 SQL 列出「作为数字」「在单引号字符串里」「在双引号字符串里」「作为名字」。
4. **词法**：按语言和方言分词。分词器只往前走，不回溯。
5. **语法**：在每个落点假设下，看值加上它前后可能的内容能不能构成合法的结构。语法不可能完整，所以解析中途停下时，已经确定的部分不撤销。
6. **语义**：从解析结果里提取「效果」，即这段结构做了什么。比如闭合字符串后加了恒真条件、联合查询、堆叠语句、延时、读写文件、执行脚本、离开所在目录、启动新命令。
7. **威胁模型**：拿效果、落点、值的位置去查威胁模型（第 6 节），得到攻击类别、置信度和一句解释。
8. **决策层**：汇总一个请求的全部发现与其他层的信号，出裁决（第 7 节）。

1. **Values**: the values to look at are taken from the request, each with its location (section 4).
2. **Decoding**: encodings are undone round by round until nothing changes, up to a bounded number of rounds. Every round's result goes on.
3. **Readings**: where the application puts the value is unknown, so each language lists the places it could land. For SQL these are "as a number", "inside a single-quoted string", "inside a double-quoted string" and "as a name".
4. **Lexing**: tokens by language and dialect. The lexer only moves forward and never backtracks.
5. **Parsing**: under each reading, whether the value, with what could come before and after it, forms a valid structure. Grammar is never complete, so a parse that stops part-way keeps what it had already established.
6. **Semantics**: the effects are taken from the parse, that is, what the structure does. Examples: an always-true condition after closing a string, a union query, a stacked statement, a delay, reading or writing a file, running script, leaving the directory, starting a new command.
7. **Threat model**: the effect, the reading and the value's location are looked up in the threat model (section 6), giving the attack category, a confidence and a one-line explanation.
8. **Decision layer**: all findings of a request and the signals of the other layers are combined into a verdict (section 7).

---

## 4. 看哪些值 / Which values

现在已经看的：每个参数的名字和值（查询串与请求体）、Cookie 的值、XML 的文本与属性值、上传文件名、请求路径；请求体读不懂时按原始内容扫描。

要补的：

| 值 | 为什么 | 注意 |
|---|---|---|
| 请求头（`Referer`、`User-Agent`、自定义头等） | 规则集看请求头，去掉规则集后没人看 | 每个头按用途单独设分析器与置信度，先量误报 |
| Cookie 的名字 | 规则集看 | 名字通常短，误报要单独量 |
| JSON 的键 | 键会被拼进查询或用作属性名（原型污染） | 键和值分开计位置 |
| XML 元素名与属性名 | 现在列为局限 | 与文本分开计位置 |
| multipart 各部分的头 | 文件名之外的部分头也会被后端读 | 按头名区分 |
| GraphQL 的参数 | API 流量里常见 | 要先有 GraphQL 解析（另一项工作） |

每个值都带位置，位置决定威胁模型里的先验：同样的 SQL 结构，出现在搜索框和出现在只应是数字的参数里，置信度不同。

Already looked at: every argument name and value (query string and body), cookie values, XML text and attribute values, uploaded file names, the request path; a body that cannot be read is scanned as raw content.

To add:

| Value | Why | Care |
|---|---|---|
| Request headers (`Referer`, `User-Agent`, custom headers and others) | The rule set looks at them; without it nothing does | An analyzer set and confidence per header by its use; false positives measured first |
| Cookie names | The rule set looks at them | Names are short; false positives measured on their own |
| JSON keys | Keys get built into queries or used as property names (prototype pollution) | Keys and values are separate locations |
| XML element and attribute names | Listed as a limitation today | Separate locations from text |
| Headers of multipart parts | Backends read part headers besides the file name | Told apart by header name |
| GraphQL arguments | Common in API traffic | Needs GraphQL parsing first (separate work) |

Every value carries its location, and the location sets the prior in the threat model: the same SQL structure gets a different confidence in a search box than in a parameter that should only hold a number.

---

## 5. 不变量 / Invariants

这些对每种语言都成立，审查按它们来查：

- **工作量线性**：每个落点假设各走一遍，不回溯；嵌套深度有上限；落点假设的个数是常数。一个请求的总工作量受每请求预算约束（[req-budget.md](req-budget.md)），超出部分按既有规则出信号，不静默。
- **不靠正则判定**：判定靠分词与解析。正则只能用在线性时间的匹配上（`regex` 库不回溯）。
- **解析停下不撤销**：已经确定的效果在解析失败后仍然算。像查询却看不出效果的值单独计数，用来发现语法缺口。
- **不静默丢弃**：认不出的、超出上限的、截断的，都出信号，带位置与原因。
- **按效果分级，不按记号分级**：关键字出现不等于效果。置信度只由效果、落点、位置决定。
- **方言差异按最宽处理**：后端用的是哪种数据库、哪种 shell、哪个浏览器不知道，所以一种写法只要在任何一种常见实现里有效果，就算有效果。哪些实现算「常见」写在各语言的说明里。
- **引擎库不用 unsafe，不加新依赖**；要加依赖时按依赖规矩单独核对。

These hold for every language, and review checks against them:

- **Linear work**: each reading is one pass without backtracking; nesting depth is bounded; the number of readings is a constant. The total work for a request is bounded by the per-request budget ([req-budget.md](req-budget.md)); what goes past it raises signals under the existing rules and is never silent.
- **No decisions by regular expression**: decisions come from tokens and parses. Regular expressions are used only for linear-time matching (the `regex` crate does not backtrack).
- **A stopped parse keeps what it found**: effects already established still count after a parse fails. Values that look like a query but show no effect are counted separately, to find gaps in the grammar.
- **Nothing dropped silently**: what is not recognised, goes past a limit or is cut short raises a signal with its location and cause.
- **Graded by effect, not by token**: a keyword being present is not an effect. Confidence comes only from the effect, the reading and the location.
- **Dialects taken at their widest**: which database, shell or browser the backend uses is unknown, so a spelling has an effect if it has one in any common implementation. Which implementations count as common is written in each language's description.
- **No unsafe code in the engine library, no new dependencies**; a dependency, if one is needed, is checked on its own under the dependency rules.

---

## 6. 威胁模型 / The threat model

威胁模型是一张数据表，不写在分析器的代码分支里。每一行是：

| 字段 | 含义 |
|---|---|
| 效果 | 语义分析得出的效果，比如 `sql.union-select`、`sql.tautology-after-close`、`html.script-runs`、`shell.new-command`、`path.leaves-root` |
| 落点 | 哪种落点假设下得出的 |
| 位置类 | 参数、Cookie、请求头（按头名）、JSON 键、路径、文件名等 |
| 类别 | 攻击类别（第 8 节） |
| 置信度 | 高：单独可以拦；中：只记分与记录，要与别的信号一起才拦；低：只记录 |
| 解释 | 给运维看的一句话 |

分成表的理由：置信度的调整是数据变更，可以单独测、单独审，误报调优不用改解析器；每次裁决都能指到表里的哪一行。

置信度的原则：

- **高**只给正常文字几乎不会产生的效果：完整的联合查询、分号后的新语句、延时、读写文件、只有数据库或解释器才有的函数、浏览器会执行的脚本、到达敏感文件的上溯、子命令替换里的命令。
- **中**给正常文字也会产生的结构：条件、比较、逻辑词、单独的标签、普通单词作命令。
- 位置会改变先验：同一个中置信效果，出现在规则或画像标明只应是数字、编号、枚举的参数里，升为高（要上下文层的参数画像，第 7 节）。

现状：表的格式已在引擎里（`crates/engine/src/threat.rs`，随引擎发布的表是 `threats.tsv`）。每行用制表符分成上面六个字段，落点与位置类可写 `*`；查表取最具体的一行，同一效果、落点、位置类写两次算错。读表时有问题的行逐条列出、不静默丢弃。表里还没有行：分析器还不报效果，行随分析器逐类加入。

The threat model is a data table, not branches in the analyzers' code. Each row is:

| Field | Meaning |
|---|---|
| Effect | The effect from semantic analysis, such as `sql.union-select`, `sql.tautology-after-close`, `html.script-runs`, `shell.new-command`, `path.leaves-root` |
| Reading | The reading it came from |
| Location class | Argument, cookie, request header (by name), JSON key, path, file name and so on |
| Category | The attack category (section 8) |
| Confidence | High: blocks on its own; medium: scored and recorded, blocks only with other signals; low: recorded |
| Explanation | One line for operators |

Why a table: changing a confidence is a data change, tested and reviewed on its own, and tuning false positives does not touch the parsers. Every verdict points to a row.

Rules for confidence:

- **High** only for effects ordinary text hardly ever has: a whole union query, a new statement after a semicolon, a delay, reading or writing a file, a function only a database or interpreter has, script a browser runs, a climb that reaches a sensitive file, a command inside command substitution.
- **Medium** for structures ordinary text also has: conditions, comparisons, logical words, a lone tag, an ordinary word used as a command.
- The location changes the prior: the same medium effect in a parameter that rules or a profile mark as holding only a number, an id or a fixed set of values is raised to high (this needs the context layer's parameter profile, section 7).

Today: the format of the table is in the engine (`crates/engine/src/threat.rs`, with `threats.tsv` the table it ships with). Each row is the six fields above separated by tabs, with `*` allowed for the reading and the location class; a lookup takes the most specific row, and the same effect, reading and location class given twice is an error. Rows with a problem are each listed when the table is read, never dropped silently. The table has no rows yet: the analyzers do not report effects yet, and rows come with them, one category at a time.

---

## 7. 决策层 / The decision layer

- 每个类别有一个**判断来源**：`rules`（由规则集决定，现状）或 `semantic`（由语义引擎决定，该类的 CRS 规则不加载）。安装级给默认值；路由级可以把某一类改回 `rules`，作为出问题时的回退。
- 来源为 `semantic` 的类别：高置信发现在拦截模式下单独拦，原因写类别与威胁模型的行；中置信发现记分，与同一请求里的其他信号（同类的其他中置信发现、上下文层的违反、行为层的来源分）合起来达到阈值才拦。合并的方式与阈值在实现时定，评测时一起报。
- 来源为 `rules` 的类别：行为同现在（[semantic.md](semantic.md) 第 4 节的 `record`、`block`、`combine`）。
- 一个类别切到 `semantic` 后，该类没有规则，`combine` 在该类上不再有意义。全部类别切换完以后，`combine` 只对用户自己加载的规则有用。
- 例外、放行、「判断不了就放行并留痕」等既有约定不变：`exclude_semantic` 按类别和位置排除；预算用尽、解码未完成等按策略的 `truncated_body` 决定，并且都出信号。
- 每个裁决附带发现列表：效果、落点、位置、威胁模型的行、解释。界面的事件详情与一键误报放行按这个列表工作。

现状：判断来源已在引擎与模块文本里（`source <类别> rules|semantic`，见 [envoy-module.md](envoy-module.md)），全部默认 `rules`，与没有这个设置时完全一样；还没有分析器的类别不能切。切到 `semantic` 后，中置信发现暂时只记录（合并方式未定）。控制面还不下发这一项，类别与规则编号的对照见 [crs-coverage.md](crs-coverage.md)。

- Each category has a **source**: `rules` (decided by the rule set, as today) or `semantic` (decided by the semantic engine, with that category's CRS rules not loaded). The install level sets the default. A route can switch one category back to `rules`, as the fallback when something goes wrong.
- For a category whose source is `semantic`: a high-confidence finding blocks on its own in blocking mode, with the category and the threat-model row as the cause. A medium-confidence finding is scored. It blocks only when it reaches a threshold together with other signals in the same request: other medium findings of the same category, violations from the context layer, or the source score from the behaviour layer. How they combine, and the threshold, are settled during implementation and reported with the evaluation.
- For a category whose source is `rules`: unchanged from today (`record`, `block`, `combine` in section 4 of [semantic.md](semantic.md)).
- Once a category moves to `semantic` it has no rules, so `combine` no longer means anything for it. When every category has moved, `combine` is only useful for rules the user loads.
- Existing conventions are unchanged: exclusions, allows, and "allow and record what cannot be judged". `exclude_semantic` excludes by category and location. An exhausted budget, decoding that did not finish and the like are decided by the policy's `truncated_body`, and all of them raise signals.
- Every verdict carries its list of findings: effect, reading, location, threat-model row and explanation. The event details and one-click false-positive exclusion in the UI work from this list.

Today: the source is in the engine and in the module's text (`source <category> rules|semantic`, see [envoy-module.md](envoy-module.md)); every source is `rules` by default, exactly as without the setting, and a category with no analyzer yet cannot be switched. Under `semantic`, medium findings are for now only recorded (how they combine is open). The control plane does not hand it down yet; the map from categories to rule ids is in [crs-coverage.md](crs-coverage.md).

---

## 8. 类别 / Categories

| 类别 | 语言与做法 | 对应的 CRS 规则文件 |
|---|---|---|
| SQL 注入 | SQL 分词与语法，多方言（MySQL、PostgreSQL、SQL Server、Oracle、SQLite） | 942 |
| XSS | 按 WHATWG 规则的 HTML 分词；脚本上下文里的 JavaScript 分词 | 941 |
| 命令注入 | sh / bash、Windows cmd、PowerShell 的分词与语法 | 932 |
| 路径穿越与文件包含 | 路径分段与规范化；包装器与远程地址 | 930、931 |
| 模板与表达式注入 | 各模板语言的定界符与表达式；JNDI 查找 | 934、944 的一部分 |
| PHP 与 Java 专项 | 函数调用、序列化对象、反射链 | 933、944 |
| NoSQL 注入 | JSON 与查询串里的操作符（`$where`、`$ne` 等） | 无（规则集覆盖很少） |
| SSRF | URL 解析，地址归类（回环、私网、链路本地、云元数据，含十进制、十六进制、IPv4 映射的 IPv6） | 934 的一部分 |
| XXE | 文档类型声明与外部实体 | 无单独文件 |
| 原型污染 | JSON 键与查询串里的 `__proto__`、`constructor.prototype` | 934 的一部分 |
| 头注入与请求拆分 | 头值里的 CR/LF 与拆分结构 | 921 的一部分 |

规则集里不属于注入的部分，不由语义引擎接手：

| CRS 规则文件 | 内容 | 接手方式 |
|---|---|---|
| 911、920、921（除拆分外）、922 | 方法、协议、multipart 合规 | 协议层与解析层的严格检查（Envoy 与请求体解析），缺的补成内置检查 |
| 913 | 扫描器识别 | 行为层（扫描与枚举）加一份自写的小规则包（AGPL-3.0） |
| 943 | 会话固定 | 自写规则包 |
| 950–956 | 响应内容泄露 | 响应检查属于下一阶段，这一项排在它之后 |

| Category | Language and approach | CRS rule files covering it |
|---|---|---|
| SQL injection | SQL lexing and grammar, several dialects (MySQL, PostgreSQL, SQL Server, Oracle, SQLite) | 942 |
| XSS | HTML tokenizing to the WHATWG rules; JavaScript lexing in script contexts | 941 |
| Command injection | Lexing and grammar for sh / bash, Windows cmd, PowerShell | 932 |
| Path traversal and file inclusion | Path segments and normalisation; wrappers and remote addresses | 930, 931 |
| Template and expression injection | Delimiters and expressions of the template languages; JNDI lookups | 934, part of 944 |
| PHP and Java specifics | Function calls, serialized objects, reflection chains | 933, 944 |
| NoSQL injection | Operators in JSON and query strings (`$where`, `$ne` and others) | None (the rule set covers little) |
| SSRF | URL parsing and address classes (loopback, private, link-local, cloud metadata, including decimal, hex and IPv4-mapped IPv6 forms) | Part of 934 |
| XXE | Document type declarations and external entities | No file of its own |
| Prototype pollution | `__proto__` and `constructor.prototype` in JSON keys and query strings | Part of 934 |
| Header injection and request splitting | CR/LF and splitting structure in header values | Part of 921 |

The parts of the rule set that are not injection are not taken over by the semantic engine:

| CRS rule files | Content | Taken over by |
|---|---|---|
| 911, 920, 921 (except splitting), 922 | Method, protocol and multipart conformance | Strict checks in the protocol and parsing layers (Envoy and body parsing), with missing ones added as built-in checks |
| 913 | Scanner detection | The behaviour layer (scanning and enumeration) plus a small rule pack of our own (AGPL-3.0) |
| 943 | Session fixation | The rule pack of our own |
| 950–956 | Data leaking in responses | Response inspection is a later stage; this item comes after it |

---

## 9. 逐类过门 / Passing one category at a time

一个类别从 `rules` 切到 `semantic` 之前，要同时满足：

1. **检出**：在该类的每个公开带标签攻击集上，语义单独的检出不低于 CRS 在同一集合上的检出。值放在参数、Cookie、请求头、JSON 请求体、XML 里分别测。
2. **误报**：在公开的正常流量集上，语义对该类的误拦明显低于 CRS 该类规则造成的误拦。
3. **对抗**：没参与实现的审查者站在攻击者角度找绕过，有复现就修掉或写明接受的理由。
4. **整体不降**：切换后整套检测（含其他仍为 `rules` 的类别）在全部攻击集上的检出不下降。CRS 按累计分数拦截，去掉一类规则可能让别的类别凑不够分，所以每切一类都要重测整体。
5. **性能**：每请求的检测耗时不高于切换前。

具体数字（「明显低于」的界线、各集合的选择）在内部评测计划里定，结果随版本公开到什么程度另定。

Before a category moves from `rules` to `semantic`, all of these must hold:

1. **Detection**: on every public labelled attack set for the category, semantic detection alone is no lower than CRS on the same set. Measured with the value in arguments, cookies, request headers, JSON bodies and XML.
2. **False positives**: on a public set of ordinary traffic, the semantic engine blocks clearly fewer requests for the category than the category's CRS rules do.
3. **Adversarial review**: a reviewer who did not build it looks for bypasses as an attacker. Each one reproduced is fixed, or its acceptance is written down with the reason.
4. **No overall drop**: after the switch, detection across all attack sets does not drop for the whole setup, including the categories still on `rules`. CRS blocks on a cumulative score, so removing one category's rules can leave others short of the threshold; every switch is followed by an overall re-measurement.
5. **Performance**: detection time per request is no higher than before the switch.

The concrete figures (where "clearly fewer" lies, which sets) are set in the internal evaluation plan. How much of the results is published with each release is decided separately.

---

## 10. 评测与它的局限 / Evaluation and its limits

- 攻击侧只用公开、带标签的数据集，标签是数据集自带的。没有做「放进真实数据库或浏览器看是否真的生效」的执行判定，所以检出数字的含义是「对公开已知载荷的覆盖」，不是对真实攻击的检出率。**证明力有限，每份报告都写明。**
- 同一批载荷换位置（Cookie、请求头、JSON）重放，用来测规则集与语义在不同位置上的差别。
- 一部分样本固定留出，不参与调试，只在验收时用。
- 现代攻击面（GraphQL、gRPC、NoSQL、SSRF 到云元数据、反序列化、原型污染）在公开数据集里很少，这些类别的检出数字会更弱，单独标注。
- 正常侧用许可证明确的公开流量集与自己的示例应用流量。

- The attack side uses only public, labelled data sets, with the labels they come with. There is no execution check (running a payload against a real database or browser to see whether it works), so a detection figure means coverage of publicly known payloads, not a detection rate for real attacks. **The evidence is limited, and every report says so.**
- The same payloads are replayed in other locations (cookies, request headers, JSON) to measure how the rule set and the semantic engine differ by location.
- Part of the samples is held out from tuning and used only for acceptance.
- Modern attack surfaces (GraphQL, gRPC, NoSQL, SSRF to cloud metadata, deserialization, prototype pollution) are thin in public data sets, so detection figures for those categories are weaker and marked as such.
- The ordinary-traffic side uses public traffic sets with clear licences and traffic from our own demo application.

---

## 11. 还没定的 / Open questions

- 中置信发现合起来拦截的方式与阈值（第 7 节）。
- 位置先验要用到的参数画像（上下文层）在哪个阶段做。
- 每个请求头用哪些分析器、什么置信度。
- 用户同时加载了 CRS、某一类来源又是 `semantic` 时：默认不加载该类 CRS 规则，还是两者都跑、按 `combine` 处理。

- How medium findings combine to block, and the threshold (section 7).
- At which stage the parameter profile (context layer) needed for location priors is built.
- Which analyzers and confidences apply to each request header.
- When a user loads CRS and a category's source is `semantic`: whether that category's CRS rules are left out by default, or both run and are treated as `combine`.
