# 语义层 / The semantic layer

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified".

代码在 `crates/engine/src/semantic/`。它在架构里的位置见 [architecture.md](architecture.md) 第 4a 节。

The code is in `crates/engine/src/semantic/`. Its place in the architecture is section 4a of [architecture.md](architecture.md).

---

## 1. 它回答什么 / The question it answers

规则问的是「这个值像不像攻击」。语义层问的是「这个值交给某种解释器，会不会真的做事」：作为 SQL 会不会改变查询，作为标记会不会执行脚本，作为路径会不会离开所在目录，作为命令行会不会启动一个新命令。两种问法互相独立，所以同一个请求被两者都认出时，可信度比任何一方单独高。

Rules ask whether a value looks like an attack. The semantic layer asks whether it would do something if it reached an interpreter: change a query as SQL, run script as markup, leave its directory as a path, start a new command as a shell command line. The two questions are independent, so a request that both recognise is more certain than either alone.

---

## 2. 看哪些值 / Which values it looks at

| 值 | 交给哪些分析器 |
|---|---|
| 每个参数的名字与值（查询串与请求体） | 全部 |
| Cookie 的值 | 全部 |
| XML 的全部文本、每段文本（两个元素标签之间）与每个属性值 | 全部 |
| 上传文件的文件名 | 只有路径 |
| 请求路径（解码一次后） | 只有路径 |

每个值先按原样看，再逐轮解码（百分号转义含 `%uXXXX`、HTML 实体）后再看，直到某一轮不再变化，最多 3 轮。后端解码几次攻击者就能编码几次；轮数有上限，因为每轮只会让值变短，工作量是值长度的常数倍。

每个请求最多分析 512 KiB 的值，每个值整段分析，所以在值的前面填充内容藏不住后面的东西。分析器都是线性的，这个预算就是工作量的上限：本机一次测量（release 构建、只有语义层），普通文本约 32 µs / KB，专门构造得慢的内容约 140 µs / KB，即预算用满时约 70 ms。大多数请求用不满预算，但不是全部：JSON 请求体会把每个键重复写进它下面每个值的名字里，默认检查上限（1 MiB）以内也能构造出超出预算的请求。超出的部分（一个值的后半段，以及之后所有的值）不分析，出信号 `semantic-value-truncated`（带第一个的位置与个数）。语义层为 `block` 或 `combine` 时，这和请求体被截断一样由策略的 `truncated_body` 决定：`block`就拦截，原因 `SemanticIncomplete`；`inspect_prefix`（默认）只记录，**这时没分析的部分里有什么，语义层都不知道**（规则层照样看全量）。值的分析顺序是请求路径、查询参数、请求体参数、Cookie、XML、文件名。解码 3 轮后值还在变，出信号 `semantic-decoding-incomplete`，不拦。

XML 的每段文本单独看，另外全文作为一个值看（连接不同元素里的文字）；段数按参数上限封顶，多出的只作为全文的一部分看，并出信号 `semantic-nodes-left-out`。注释、CDATA、处理指令不切分文本段，后端读一个元素的文本时它们本来就是连在一起的。

| Value | Analyzers it is offered to |
|---|---|
| Every argument name and value (query string and body) | All |
| Cookie values | All |
| All XML text, each run of text between two element tags, and every attribute value | All |
| Uploaded file names | Paths only |
| The request path (decoded once) | Paths only |

Each value is looked at as sent, then again after every further round of decoding (percent escapes including `%uXXXX`, HTML entities), until a round changes nothing, at most 3 rounds. An attacker can encode as many times as the backend decodes; the rounds are bounded because each can only shorten the value, so the work is a constant multiple of its length.

At most 512 KiB of values are analyzed per request, each value whole, so padding the front of a value does not hide what follows. The analyzers are linear, so the budget bounds the work: in one measurement here (release build, the semantic layer alone), ordinary text took about 32 µs per KB and content made to be slow about 140 µs per KB, about 70 ms for the full budget. Most requests stay within it, but not all: a JSON body repeats each key in the name of every value below it, so a request past the budget can be crafted under the default inspection limit (1 MiB). What does not fit (the rest of a value, and every value after it) is not analyzed, and the signal `semantic-value-truncated` is raised (with the first one's location and the count). With the layer at `block` or `combine`, the policy's `truncated_body` decides as it does for a body cut short: `block` blocks with cause `SemanticIncomplete`; `inspect_prefix` (the default) records, **and then the semantic layer knows nothing of what was not analyzed** (the rule layer still sees all of it). Values are taken in this order: the request path, query arguments, body arguments, cookies, XML, file names. A value that still changes after 3 rounds of decoding raises `semantic-decoding-incomplete` and does not block.

Each run of XML text is looked at on its own, and the whole text as one more value (it joins text from different elements); runs beyond the argument limit are looked at only as part of the whole text, and raise `semantic-nodes-left-out`. Comments, CDATA sections and processing instructions do not split a run: a backend reading an element's text gets them joined.

---

## 3. 分析器 / The analyzers

| 分析器 | 怎么判断 | 高置信 | 中置信 |
|---|---|---|---|
| SQL 注入 | libinjection 的分词与指纹（移植，与原版逐条一致） | 指纹命中 | — |
| XSS | libinjection 的 HTML5 分词与黑名单 | 命中 | — |
| 路径穿越 | 两种分隔符都认，丢掉空段与 `.`，`..` 上一级；看最低点是否高于起点、是否指向敏感文件；`NUL` 之后的部分丢掉 | 上溯并到达敏感文件；绝对路径指向系统文件（`/etc/passwd`、`/etc/shadow`、`/proc/self`、`win.ini`、`boot.ini`） | 只上溯、没有到达敏感文件（构建配置里常见 `../../../assets/logo.png`）；绝对路径指向其它敏感文件（工单里会出现 `~/.ssh`、`System32\drivers\etc\hosts`） |
| 文件包含 | 值以 `php://`、`file://`、`expect://`、`phar://`、`data://` 等包装器开头；或是 `data:类型/子类型` 开头的数据 URL | 包装器 | 数据 URL（头像、富文本内嵌图片就是这样发的）。`data:` 后面不是媒体类型的不算 |
| 命令注入 | 先去掉 shell 会去掉的东西（引号、反斜杠、`$@`，`$IFS` 当空白），再看每个命令起点（`;` `|` `&` 换行、反引号、`$(`）后面的词是不是已知命令；后面紧跟 `=` 的是赋值（查询串里的 `&id=7`），不算 | `$(…)` 里的已知命令；分隔符后面的强命令（`whoami`、`uname`…），且后面是参数或值的结尾 | 其余：也常见于文字的强命令（`id`、`ping`、`python`、`ssh`、`curl` 等，`Java & Python`、`Thanks!\nPing me` 这样的文字里就有）；反引号里的命令（Markdown 用反引号引代码）；普通单词命令（`cat`、`ls`…）后面跟着像参数的东西 |

| 模板与表达式注入 | 先还原只改写文字的嵌套查找（`${lower:j}`、`${::-n}`、`${env:X:-d}`），再在各家模板的定界符（`${}` `#{}` `{{}}` `{% %}` `<%= %>` `<# >` 等；OGNL 的 `%{}` 不认，因为它和普通文字里的百分号花括号分不开，误报没量过）里找通向运行时的名字（`jndi:`、`java.lang`、`__class__`、`__globals__`、OGNL 的 `#_memberAccess`、Freemarker 的 `?new()` 等） | 定界符里有通向运行时的名字 | 定界符里只有探测求值的算式（`{{7*7}}`、`${7*'7'}`） |

| Analyzer | How it decides | High confidence | Medium confidence |
|---|---|---|---|
| SQL injection | libinjection's tokenizer and fingerprints (a port that matches the original case for case) | A fingerprint matches | — |
| XSS | libinjection's HTML5 tokenizer and block list | A match | — |
| Path traversal | Either separator; empty and `.` segments dropped, `..` one level up; whether the lowest point is above the start, whether it reaches a sensitive file; anything after a `NUL` dropped | Climbs and reaches a sensitive file; an absolute path to a system file (`/etc/passwd`, `/etc/shadow`, `/proc/self`, `win.ini`, `boot.ini`) | Climbs without reaching a sensitive file (build settings use `../../../assets/logo.png`); an absolute path to another sensitive file (support tickets quote `~/.ssh` and `System32\drivers\etc\hosts`) |
| File inclusion | The value starts with a wrapper such as `php://`, `file://`, `expect://`, `phar://`, `data://`; or is a data URL, `data:type/subtype` | A wrapper | A data URL (avatars and images inlined in rich text are sent this way). `data:` not followed by a media type does not count |
| Command injection | First removes what a shell removes (quotes, backslashes, `$@`; `$IFS` read as a blank), then checks whether the word after each command start (`;` `|` `&` newline, backtick, `$(`) is a known command; a word followed directly by `=` is an assignment (`&id=7` in a query string) and does not count | A known command inside `$(…)`; a strong command (`whoami`, `uname`…) after a separator, followed by arguments or the end of the value | The rest: strong commands that are also common in text (`id`, `ping`, `python`, `ssh`, `curl` and others; `Java & Python` and `Thanks!\nPing me` contain them); a command in backticks (Markdown quotes code in backticks); an ordinary-word command (`cat`, `ls`…) followed by something that looks like an argument |

| Template and expression injection | First resolves nested lookups that only rewrite text (`${lower:j}`, `${::-n}`, `${env:X:-d}`), then looks inside the delimiters of the common template languages (`${}` `#{}` `{{}}` `{% %}` `<%= %>` `<# >` and others; OGNL's `%{}` is not recognised, as it cannot be told from a percent sign and braces in ordinary text and its false positives have not been measured) for names that lead into the runtime (`jndi:`, `java.lang`, `__class__`, `__globals__`, OGNL's `#_memberAccess`, Freemarker's `?new()` and others) | A name that leads into the runtime inside delimiters | Only the arithmetic that probes for evaluation (`{{7*7}}`, `${7*'7'}`) |

---

## 4. 对裁决的影响 / Effect on the verdict

每个发现是一个信号：层为 `Semantic`，编号 `semantic-<种类>`，带位置、证据（截短）、置信度，以及解码了几轮才认出。每个值每种只报一个（最有把握的那个），每个请求最多列 32 个，多出的数目单独报一个信号。先判定、后截断：能拦的发现排在最前，不会被挤出列表。

策略项 `semantic`（模块里是按路由配置的同名一行）：

| 取值 | 行为 |
|---|---|
| `off` | 不运行 |
| `record`（默认） | 只出信号，不影响裁决 |
| `block` | 高置信的发现单独就能拦截，原因是 `Semantic { kind }`；中置信只出信号 |
| `combine` | 两层对同一类攻击都有发现才拦：高置信的发现，加上同一请求里任何一条同类规则命中；中置信的发现，加上同类规则命中在同一个值上。原因是 `Combined { kind, rule_id }`。语义层单独的发现不拦；规则层单独照旧按规则集的阈值拦 |

`block` 下的高置信发现遵守规则层对这个请求的安排，不拦截、只记录，并出信号 `semantic-held-back` 说明原因：

- 规则对这个请求执行了 `allow`（整个请求范围；只放行一个阶段的不算），或用 `ctl:ruleEngine=Off` / `DetectionOnly` 关掉了拦截；
- 规则用 `ctl:ruleRemoveById` / `ruleRemoveByTag` 移除了某类攻击的规则，或者策略排除了它们（`exclude_rules`）：这一类发现不拦；
- 规则用 `ctl:ruleRemoveTarget*` 把某个值从某类攻击的规则里移除：这个值上这一类发现不拦；
- 策略用 `exclude_semantic` 把某个值从某一类里排除：这个值上这一类发现不拦。

策略的 `exclude_target`（按目标排除规则）**不**影响语义层：为一条有噪音的规则排除某个参数，不该连这个参数上往往最准的那一层也放掉。语义层自己在某个参数上误报时，用 `exclude_semantic` 单独排除。规则文件里的 `ctl:ruleRemoveTarget*` 仍然算，因为应用排除包（如 CRS 的 WordPress 排除）就是靠它说明「这个字段本来就会有这类内容」。

「某类攻击的规则」按规则编号认，不按标签：编号落在哪个类别的区间里（[crs-coverage.md](crs-coverage.md)），就只放掉那一类的发现。SQL 注入 942，XSS 941，命令注入 932，路径穿越与文件包含 930、931（两种发现一起），模板注入 934 的一部分与 944150–944152。标签在类别之间是共用的（`attack-rce` 同时在命令、Node.js、Java 与响应阶段的规则上），按标签认会让排除一条 Java 规则就放掉命令注入。只要被移除或被排除的规则里有一条属于这一类，就算；不属于任何类别的规则（自定义规则、921200 等）不放掉任何发现。这是为了让语义层的误报能按路由、按参数调掉，代价是排除一条规则也会放掉同类的语义发现；它们仍作为信号出现。规则文件里静态写的排除（`SecRuleUpdateTargetById` 之类）不算。注意规则集自己的这类开关同样生效：CRS 的抽样（`tx.sampling_percentage` 小于 100）对没抽中的请求执行 `ctl:ruleRemoveByTag=OWASP_CRS`，这些请求上语义层也只记录。

规则集整体关掉（`SecRuleEngine Off`）时什么都没有解析，语义层没法运行，出信号 `semantic-not-run`。

默认只记录，是因为误报率还只在小样本上量过（见下节）。在更大的正常流量集上量过之前，它提供信息，不做决定。

`combine` 的用意：规则集按分数拦，单条规则命中的分数常常不到阈值；语义层单独拦，误报全由它承担。两层独立判断同一类攻击时，同时出错的可能比任何一方单独出错小，所以只在两者一致时拦。它比 `record` 拦得多（分数不到阈值、但语义层确认了的请求），比 `block` 拦得少（语义层单独的发现不拦）。这个判断依据是推断，两层的误报是否独立**未验证**，要靠误报评测；下面的标签对应让命令规则也能与模板发现一致，两层在这类上更不独立。

「同类规则」（`combine` 判断是否一致用）与上面「放掉」不同，按标签认：SQL 注入 `attack-sqli`，XSS `attack-xss`，路径穿越 `attack-lfi`，文件包含 `attack-lfi` / `attack-rfi`，命令注入 `attack-rce`，模板注入 `attack-ssti` / `attack-injection-java`，另宽两处：文件包含另认 `attack-injection-php`（规则集在 PHP 规则 933140、933200 里查流包装器），模板注入另认 `attack-rce`（规则集把 Log4Shell 944150 记在远程代码执行下）。只宽在「一致」上，不宽在「放掉」上：放掉只按编号所属类别算（见上）。规则命中的是它自己的模式，「同类」是按标签推的，所以信号写的是「带这类标签的规则也命中了」。

「同一个值」按值比较位置，比较规则命中过的每一个值（含链式规则的每一环），不只是最后一个：`ARGS`、`ARGS_GET`、`ARGS_POST` 是同一组参数，`REQUEST_FILENAME`、`REQUEST_BASENAME` 是请求路径（`REQUEST_URI` 之类含查询串，不算），XML 整份算一个值。只算拦截模式下执行得到的规则（`allow` 之后的不算），只算请求阶段，只算会记录的规则。

两层一致时，不论哪种取值都出信号 `semantic-agrees`（规则编号、在同一个值上还是请求的别处），只记录时也能看出 `combine` 会怎么判。

Every finding is a signal: layer `Semantic`, id `semantic-<kind>`, with its location, evidence (shortened), confidence, and how many rounds of decoding it took. One finding per kind per value (the most certain), at most 32 listed per request; the number left out is reported as a signal of its own. Findings are decided before the list is cut, and the ones that block come first, so they are never the ones left out.

The policy setting `semantic` (a line of the same name in the module's route configuration):

| Value | Behaviour |
|---|---|
| `off` | Does not run |
| `record` (default) | Signals only; the verdict is unaffected |
| `block` | A high-confidence finding blocks on its own, with cause `Semantic { kind }`; medium confidence is a signal only |
| `combine` | Blocks when both layers find the same kind of attack: a high-confidence finding and any rule of that kind matching in the request; a medium-confidence finding and a rule of that kind matching the same value. The cause is `Combined { kind, rule_id }`. The semantic layer alone does not block; the rules alone still block at the rule set's threshold |

Under `block`, a high-confidence finding follows what the rules decided for the request: it does not block, it is recorded, and the signal `semantic-held-back` says why:

- a rule ran `allow` on the request (for the whole request; allowing one phase does not count), or switched blocking off with `ctl:ruleEngine=Off` / `DetectionOnly`;
- a rule removed the rules for a kind of attack with `ctl:ruleRemoveById` / `ruleRemoveByTag`, or the policy excludes them (`exclude_rules`): findings of that kind do not block;
- a rule removed a value from the rules for a kind of attack with `ctl:ruleRemoveTarget*`: findings of that kind on that value do not block;
- the policy leaves a value out of one kind with `exclude_semantic`: findings of that kind on that value do not block.

The policy's `exclude_target` (taking a value away from rules) does **not** reach the semantic layer: leaving a parameter out of one noisy rule must not also give up the layer that is often the most exact on it. When the semantic layer itself is wrong on a parameter, `exclude_semantic` leaves it out. `ctl:ruleRemoveTarget*` in rule files still counts, because application exclusion packages (such as the CRS WordPress exclusions) use it to say that a field is expected to hold such content.

"The rules for a kind of attack" are recognised by their ids, not their tags: the category whose range a rule's id falls in ([crs-coverage.md](crs-coverage.md)) is the only one whose findings it releases. SQL injection 942, XSS 941, command injection 932, path traversal and file inclusion 930 and 931 (both kinds together), template injection part of 934 and 944150–944152. Tags are shared across categories (`attack-rce` is on command, Node.js, Java and response rules alike), and going by them let excluding one Java rule release command injection. One removed or excluded rule of the category is enough; a rule in no category (a custom rule, 921200 and the like) releases nothing. This is what lets the layer's false positives be tuned away per route and per argument; the price is that excluding one rule also releases the semantic findings of its kind. They still appear as signals. Exclusions written statically in the rule files (`SecRuleUpdateTargetById` and the like) do not count. The rule set's own switches of this kind count as well: CRS sampling (`tx.sampling_percentage` below 100) runs `ctl:ruleRemoveByTag=OWASP_CRS` on the requests it does not sample, and on those the semantic layer records only.

When the whole rule set is off (`SecRuleEngine Off`), nothing is parsed and the layer cannot run; the signal `semantic-not-run` says so.

The default records only, because the false-positive rate has been measured on a small sample so far (next section). Until it has been measured on a larger set of ordinary traffic, the layer informs and does not decide.

The idea of `combine`: the rule set blocks on a score, and one rule's match often stays below the threshold; the semantic layer blocking alone carries all of its own false positives. When two independent judgements find the same kind of attack, both being wrong is less likely than either alone, so only their agreement blocks. It blocks more than `record` (requests below the threshold that the semantic layer confirms) and less than `block` (the semantic layer alone does not block). This reasoning is inferred: whether the two layers' false positives are independent is **unverified** and needs the false-positive measurement; the tag table below also lets command rules agree with template findings, which makes the two layers less independent there.

"Rules of the same kind" (for agreement under `combine`) are recognised by their tags, unlike releasing above: SQL injection `attack-sqli`, XSS `attack-xss`, path traversal `attack-lfi`, file inclusion `attack-lfi` / `attack-rfi`, command injection `attack-rce`, template injection `attack-ssti` / `attack-injection-java`, wider in two places: file inclusion also takes `attack-injection-php` (the rule set looks for stream wrappers in its PHP rules 933140 and 933200), template injection also takes `attack-rce` (the rule set files Log4Shell, 944150, under remote code execution). Wider for agreeing only, not for releasing: releasing goes by the category of the rule's id alone (above). A rule matches its own pattern and "the same kind" is read from its tags, so the signal says that a rule tagged for the kind matched as well.

"The same value" compares locations by the value they name, against every value the rule matched (in each link of a chain), not only the last: `ARGS`, `ARGS_GET` and `ARGS_POST` are the same arguments, `REQUEST_FILENAME` and `REQUEST_BASENAME` are the request path (`REQUEST_URI` and the like hold the query string and are not), and an XML document is one value. Only rules that block mode reaches count (none after an `allow`), only in the request phases, only rules that log.

When the two agree, the signal `semantic-agrees` is raised whatever the setting (with the rule id, and whether on the same value or elsewhere in the request), so a record shows what `combine` would have done.

---

## 5. 量过的 / What has been measured

`crates/engine/tests/semantic.rs`，数字钉在测试里，当次实跑：

| 语料 | 数量 | 结果 |
|---|---|---|
| libinjection 的「不是攻击」清单 `false_positives.txt` | 423 | 21 条被判为 SQL 注入，全部来自 libinjection 本身（其中 8 条在文件里是编码过的，解码后相同）。路径、命令、模板分析器 0 条 |
| libinjection 的 SQL 注入载荷 `sqli-*.txt` | 85802 | 85787 条认出（99.98%） |
| libinjection 的 XSS 载荷 `xss-*.txt` | 81417 | 81399 条认出（99.98%） |
| 规则集 v4.30.0 自带测试里的 6 个正常请求 | 6 | 0 个信号 |
| 同一测试里的 9 类攻击 | 9 | 测试断言认出 4 类：路径穿越、SQL 注入、PHP 伪协议、JNDI。XSS 与命令注入两类有发现但测试没断言，命令注入那条是中置信，单独开拦截时不拦。其余 3 类（方法、扫描器、SSRF）不在它读的语言里 |

另外，审查时找出的一批正常输入（嵌套的回跳地址、`user=bob&id=12`、多行留言、技能列表、Markdown 里的代码、内嵌图片、`Data: Q3 …`、`../../../assets/logo.png`、`~/.ssh` 路径等）钉在各分析器的单元测试里：都不是高置信，查询串式的赋值根本不报。这只说明这些写法不再拦，不是误报率。

载荷集来自 SQL 注入与 XSS 检测器移植的同一个上游，检出率高是意料之中，不能当作对其它攻击写法的检出率。路径、命令、模板分析器还没有公开的载荷集来量检出率。误报只在 423 条短字符串上量过，**未验证**真实流量。

`crates/engine/tests/semantic.rs`, with the numbers pinned in the test, measured on this run:

| Corpus | Size | Result |
|---|---|---|
| libinjection's list of strings that are not attacks, `false_positives.txt` | 423 | 21 read as SQL injection, all by libinjection itself (8 of them are written encoded in the file and read the same decoded). The path, command and template analyzers: 0 |
| libinjection's SQL injection payloads, `sqli-*.txt` | 85802 | 85787 recognised (99.98%) |
| libinjection's XSS payloads, `xss-*.txt` | 81417 | 81399 recognised (99.98%) |
| The 6 ordinary requests of the rule set v4.30.0 load test | 6 | 0 signals |
| The 9 kinds of attack of the same test | 9 | The test asserts 4 are recognised: path traversal, SQL injection, PHP wrapper, JNDI. XSS and command injection are found but not asserted, and the command injection one is medium confidence, not blocked by the layer alone. The other 3 (method, scanner, SSRF) are in no language it reads |

In addition, ordinary inputs found during review (a nested return address, `user=bob&id=12`, multi-line messages, lists of skills, code in Markdown, inlined images, `Data: Q3 …`, `../../../assets/logo.png`, `~/.ssh` paths and others) are pinned in the analyzers' unit tests: none is high confidence, and assignments in a query string are not reported at all. This says only that these are no longer blocked; it is not a false-positive rate.

The payload sets come from the same upstream as the ported SQL injection and XSS detectors, so the high rate is expected and is not a detection rate for other ways of writing attacks. The path, command and template analyzers have no public payload set to measure detection against yet. False positives have been measured on 423 short strings only; real traffic is **unverified**.

---

## 6. 还没做的 / Not built yet

- XML 元素名与属性名（`detection.md` 里记为局限）。
- 请求头：目前只看 Cookie 的值（Cookie 的名字不看，规则集是看的）。`Referer`、`User-Agent` 之类要先量误报。
- 命令、路径、模板三个分析器对已知的变形写法覆盖不全，独立审查列出了一批没有信号或只有中置信的写法；规则层能拦其中一部分。这些写法在扩充分析器之前不在这里列出。
- 在大的正常流量集上量误报；路径、命令、模板的载荷集。

- XML element and attribute names (recorded as a limitation in `detection.md`).
- Request headers: only cookie values are looked at so far (not cookie names, which the rule set does look at). `Referer`, `User-Agent` and the like need their false-positive rate measured first.
- The command, path and template analyzers do not cover all known variant spellings; the independent review listed a number that raise no signal or only medium confidence, and the rule layer stops part of them. They are not listed here until the analyzers are extended.
- Measuring false positives on a large set of ordinary traffic; payload sets for paths, commands and templates.
