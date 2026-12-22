# 核心规则集覆盖图 / Core Rule Set coverage map

每一节先中文、后英文，内容一致。按 OWASP 核心规则集（CRS）v4.30.0 的规则编号写，说明每条规则属于哪个攻击类别、由哪一层接手（[semantic-engine.md](semantic-engine.md) 第 8 节）。类别的规则编号区间写在引擎里（`crates/engine/src/category.rs`），区间可以细到单条规则：一份文件被切开时，区间外的规则在该类切换后照常加载；不属于任何类别的规则（目前只有 921200 LDAP）不论怎么切都加载。测试 `crates/engine/tests/categories.rs` 对照钉死的规则集检查：911–944 的每条请求检测规则恰好属于一个类别（921200 除外），区间里没有拦截的规则，也没有替别的类别计分或改变处理方式的规则（协议类里 920539、921180、922110 只作用于本类，一起进出）。规则集升级后编号若有变动，这个测试会失败。

同一张区间表也决定「排除一条规则放掉哪些语义发现」：只放掉这条规则编号所属类别的发现，不按标签推（规则集的 `attack-rce` 等标签跨类别共用）；不属于任何类别的规则不放掉任何发现。

Each section is written in Chinese first, then English, with the same content. Written against the rule ids of the OWASP Core Rule Set (CRS) v4.30.0: which attack category each rule belongs to, and which layer takes it over ([semantic-engine.md](semantic-engine.md), section 8). The id ranges of the categories are in the engine (`crates/engine/src/category.rs`); ranges go down to single rules: where a file is split, what a range leaves out stays loaded when the category is switched, and a rule in no category (today only 921200, LDAP) stays loaded whatever is switched. The test `crates/engine/tests/categories.rs` checks them against the pinned rule set: every request detection rule of 911–944 belongs to exactly one category (except 921200), no rule in the ranges blocks, and none keeps score for or changes the processing of another category (920539, 921180 and 922110 in the protocol category act only on their own and go with it). A rule set release that moves ids fails that test.

The same table decides which semantic findings excluding a rule releases: only those of the category its id belongs to, never inferred from tags (the rule set shares tags such as `attack-rce` across categories); a rule in no category releases none.

---

## 1. 按文件 / By file

每个文件开头的 `9xx011`–`9xx018` 是按检测等级跳过本文件的标记，不属于任何类别；类别只包含 `9xx100` 起的检测规则。「判断来源」为 `semantic` 时，该类别的规则不运行，由语义层的对应分析器决定；默认全部是 `rules`。

The `9xx011`–`9xx018` rules at the top of each file skip the file by paranoia level and belong to no category; categories hold the detection rules from `9xx100` on. When a category's source is `semantic`, its rules do not run and the semantic layer's analyzers for it decide; by default every source is `rules`.

| 文件 | 内容 | 类别 | 接手方 |
|---|---|---|---|
| 901、905、949、959、980 | 初始化、例外、计分与拦截、关联 | 无（基础设施） | 加载规则集时照常运行；不加载时没有 |
| 911 | 请求方法 | `protocol` | 协议层与解析层的严格检查 |
| 913 | 扫描器识别 | `scanner` | 行为层，加自写规则包 |
| 920 | 协议合规 | `protocol` | 协议层与解析层的严格检查 |
| 921 | 协议攻击 | 按规则分，见第 2 节 | |
| 922 | multipart 合规 | `protocol` | 协议层与解析层的严格检查 |
| 930 | 本地文件包含、路径穿越 | `path-traversal` | 语义层：`path-traversal`、`file-inclusion` 分析器 |
| 931 | 远程文件包含 | `path-traversal` | 同上 |
| 932 | 命令执行 | `command-injection` | 语义层：`command-injection` 分析器 |
| 933 | PHP | `php-java` | 语义层，分析器未做 |
| 934 | 通用注入 | 按规则分，见第 2 节 | |
| 941 | XSS | `xss` | 语义层：`xss` 分析器 |
| 942 | SQL 注入 | `sqli` | 语义层：`sqli` 分析器 |
| 943 | 会话固定 | `session-fixation` | 自写规则包 |
| 944 | Java | 按规则分，见第 2 节 | |
| 950–956 | 响应内容泄露 | 响应 | 响应检查阶段之后再定 |

| File | Content | Category | Taken over by |
|---|---|---|---|
| 901, 905, 949, 959, 980 | Initialisation, exceptions, scoring and blocking, correlation | None (infrastructure) | Runs as usual while the rule set is loaded; absent otherwise |
| 911 | Request methods | `protocol` | Strict checks in the protocol and parsing layers |
| 913 | Scanner detection | `scanner` | The behaviour layer, plus a rule pack of our own |
| 920 | Protocol conformance | `protocol` | Strict checks in the protocol and parsing layers |
| 921 | Protocol attacks | By rule, see section 2 | |
| 922 | Multipart conformance | `protocol` | Strict checks in the protocol and parsing layers |
| 930 | Local file inclusion, path traversal | `path-traversal` | Semantic layer: the `path-traversal` and `file-inclusion` analyzers |
| 931 | Remote file inclusion | `path-traversal` | The same |
| 932 | Command execution | `command-injection` | Semantic layer: the `command-injection` analyzer |
| 933 | PHP | `php-java` | Semantic layer, no analyzer yet |
| 934 | Generic injection | By rule, see section 2 | |
| 941 | XSS | `xss` | Semantic layer: the `xss` analyzer |
| 942 | SQL injection | `sqli` | Semantic layer: the `sqli` analyzer |
| 943 | Session fixation | `session-fixation` | A rule pack of our own |
| 944 | Java | By rule, see section 2 | |
| 950–956 | Data leaking in responses | Responses | Decided after response inspection |

---

## 2. 按规则分的文件 / Files split by rule

规则说明取自规则集自己的 `msg`。

The descriptions are the rule set's own `msg`.

| 规则 rule | 说明 msg | 类别 category | 接手方 taken over by |
|---|---|---|---|
| 921110 | HTTP Request Smuggling Attack | `header-injection` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 921120、921130 | HTTP Response Splitting Attack | `header-injection` | 同上 / the same |
| 921140 | HTTP Header Injection Attack via headers | `protocol` | 协议层：头值里的控制字节 / protocol layer: control bytes in header values |
| 921150、921151 | HTTP Header Injection Attack via payload (CR/LF detected) | `header-injection` | 同上 / the same |
| 921160 | HTTP Header Injection Attack via payload (CR/LF and header-name detected) | `header-injection` | 同上 / the same |
| 921190 | HTTP Splitting (CR/LF in request filename detected) | `header-injection` | 同上 / the same |
| 921170、921180、921210、921220 | HTTP Parameter Pollution | `protocol` | 协议层与解析层 / protocol and parsing layers |
| 921200 | LDAP Injection Attack | 无 / none | 不论怎么切都加载；设计的类别表里没有 LDAP，归属待定 / always loaded; the design's table of categories has no LDAP, to settle |
| 921230 | HTTP Range Header detected | `protocol` | 协议层与解析层 / protocol and parsing layers |
| 921240 | mod_proxy attack attempt detected（目标里的 `unix:` / `unix:` in the target） | `ssrf` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 921250 | Old Cookies V1 usage attempt detected | `protocol` | 同上 / the same |
| 921421、921422 | Content-Type header: Dangerous content type outside the mime type declaration | `protocol` | 同上（mxwaf 的默认补充已移除这两条）/ the same (removed by mxwaf's defaults) |
| 934100、934101 | Node.js Injection Attack | `template-injection` | 语义层：`template-injection` 分析器 / semantic layer: the `template-injection` analyzer |
| 934110 | Possible SSRF Attack: Cloud provider metadata URL in Parameter | `ssrf` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 934120 | Possible SSRF Attack: URL Parameter using IP Address | `ssrf` | 同上 / the same |
| 934130 | JavaScript Prototype Pollution | `prototype-pollution` | 同上 / the same |
| 934140 | Perl Injection Attack | `template-injection` | 语义层：`template-injection` 分析器 / semantic layer: the `template-injection` analyzer |
| 934150 | Ruby Injection Attack | `template-injection` | 同上 / the same |
| 934160 | Node.js DoS attack | `template-injection` | 同上 / the same |
| 934170 | PHP data scheme attack（规则集标为 SSRF / tagged SSRF by the rule set） | `ssrf` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 934180、934200 | Server-Side Template Injection | `template-injection` | 语义层：`template-injection` 分析器 / semantic layer: the `template-injection` analyzer |
| 934190 | Possible SSRF Attack: Scheme-less localhost or internal hostname | `ssrf` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 934210、934220 | ORM Lookup Operator Injection | `template-injection` | 同 934 的其余规则；按效果更近 `nosql`，以后再定 / with the rest of 934; closer to `nosql` by effect, to settle later |
| 944100–944140 | Java classes, process spawn, serialization, script upload | `php-java` | 语义层，分析器未做 / semantic layer, no analyzer yet |
| 944150、944151、944152 | Potential Remote Command Execution: Log4j / Log4shell | `template-injection` | 语义层：`template-injection` 分析器（JNDI 查找）/ semantic layer: the `template-injection` analyzer (JNDI lookups) |
| 944200–944300 | Java serialization magic bytes, suspicious methods, class loading | `php-java` | 语义层，分析器未做 / semantic layer, no analyzer yet |

---

## 3. 没有对应规则的类别 / Categories without rules

`nosql`、`xxe` 在规则集里没有对应规则（`xxe` 只有解析层的拒绝），切换它们不会去掉任何规则。它们和其他「分析器未做」的类别一样（`protocol`、`scanner`、`session-fixation` 也是：接手它们的不是语义分析器，而是协议层的检查与自写规则包，做出来之前同样没有），判断来源只能是 `rules`，配成 `semantic` 会被拒绝。

`nosql` and `xxe` have no rules in the rule set (`xxe` only the parser's refusals), so switching them leaves no rule out. Like the other categories with nothing to decide them yet (so are `protocol`, `scanner` and `session-fixation`: what takes them over is the protocol layer's checks and a rule pack of our own rather than a semantic analyzer, and neither exists yet), their source can only be `rules`, and `semantic` is refused.
