# 误报评测 / False-positive measurement

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified".

---

## 1. 数据与方法 / Data and method

数据：open-appsec WAF 对比项目的 Legitimate 数据集（Apache-2.0，见其仓库页面；压缩包里没有许可证文件），录自 692 个真实网站上的正常浏览（注册、购物车、搜索等），共 1,040,242 个请求。数据不在本仓库里：从 `https://downloads.openappsec.io/waf-comparison-project/legitimate.zip` 下载（2026-10-19 取到的文件 SHA-256 为 `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778`），解压后用 `scripts/fp-convert.py` 转成测试读的格式。**数据里有录制时的会话 Cookie 和真实主机名**：转换脚本与测试都只输出计数与规则编号，不输出请求内容。

方法（`crates/rules/tests/false_positives.rs`）：规则集 v4.30.0，按网关镜像的方式加载（`crs-setup.conf.example` + `rules/`）；拦截模式；请求体按模块默认值检查前 1 MiB（本文数字是 128 KiB 与 0.1 之前的默认值下量的，未按新默认重测）；其余策略取引擎默认值。每个请求算一次裁决，**被判为拦截即计为误报**（数据集里全是正常请求）。

Data: the Legitimate data set of the open-appsec WAF comparison project (Apache-2.0 per its repository page; the archive has no licence file), recorded while browsing 692 real sites normally (sign-ups, carts, searches and the like), 1,040,242 requests. It is not in this repository: download it from `https://downloads.openappsec.io/waf-comparison-project/legitimate.zip` (the file fetched on 2026-10-19 has SHA-256 `58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778`), unpack it and convert it with `scripts/fp-convert.py`. **The data holds the session cookies and real host names of the recording**: the script and the test print counts and rule ids only, never a request.

Method (`crates/rules/tests/false_positives.rs`): rule set v4.30.0 loaded as the gateway image loads it (`crs-setup.conf.example` + `rules/`); block mode; the first 128 KiB of a body inspected, the default before 0.1 (0.1 inspects 1 MiB; the figures here were not measured again under the new defaults); every other setting the engine's default (a body in a format that is not parsed blocks, a body cut short blocks). One decision per request, and **every block counts as a false positive** (the set holds ordinary requests only).

```
python3 -I scripts/fp-convert.py <Legitimate 目录 / directory> <转换结果 / out file>
MXWAF_FP_REQUESTS=<转换结果 / out file> \
  cargo test --release -p mxwaf-rules --test false_positives -- --ignored --nocapture
```

---

## 2. 结果 / Results

2026-10-19，一次全量运行（约 30 分钟，本机）。/ 2026-10-19, one full run (about 30 minutes, one machine).

| 设置 / Setting | 被拦 / Blocked | 比例 / Rate |
|---|---|---|
| PL1，只看规则（`semantic record`）/ PL1, rules only | 280,795 | 26.99% |
| PL1，`semantic combine` | 280,795 | 26.99% |
| PL1，`semantic block` | 280,796 | 26.99% |
| PL2，只看规则 / PL2, rules only | 681,648 | 65.53% |
| PL2，`semantic combine` | 681,648 | 65.53% |

PL1 的 280,795 个，按原因：/ PL1's 280,795, by cause:

| 原因 / Cause | 个数 / Count |
|---|---|
| 规则集的分数超过阈值（949110）/ The rule set's score over the threshold (949110) | 164,232 |
| 请求体格式不解析（`unparsed_body block`）/ A body in a format that is not parsed | 112,562 |
| 请求体格式错误 / A malformed body | 1,655 |
| 请求体超过检查上限 / A body over the inspection limit | 1,310 |
| 参数个数超过上限 / More arguments than the limit | 1,036 |

- **不解析的请求体**里 102,358 个是 `text/plain`（浏览器的统计与信标上报一类），其次是无类型 4,374、`application/csp-report` 1,576、各种 protobuf。这一类是策略默认值造成的，不是检测误判。
- **分数拦截**的贡献者集中在 Cookie：932270（shell 波浪号展开）在 Cookie 上 80,687 次，942550（JSON 式 SQL）36,910 次，942100（libinjection SQL）7,643 次，932330 6,776 次。932270 匹配到的片段是 `=~-1`、`|~-1`（只看了匹配到的几个字符，没看 Cookie 原文）：规则的字符类 `[...:->...]` 包含 `=`，按 PCRE 的语义也会命中，所以判断是规则集本身的行为、不是本引擎的偏差——**这一点是推断，没有用 Coraza 或 libmodsecurity 跑同一份数据对照（未验证）**。
- **语义层**：有高置信语义发现的请求 14,230 个（1.37%），两层一致的 17,063 个（PL1）。`combine` 与 `block` 几乎没有多拦（`block` 多 1 个），因为这些请求规则层本来就拦了。换句话说，**语义层单独拦的误报上限是 1.37%，而规则层单独是约 15.8%（分数拦截）**；但 `combine` 不会让规则层少拦，所以按现在的设计，加上语义层不降低误报。

- **Bodies not parsed**: 102,358 are `text/plain` (browser analytics and beacons and the like), then no type 4,374, `application/csp-report` 1,576, and several protobuf types. This is the policy default at work, not a detection mistaken.
- **Score blocks** come mostly from cookies: 932270 (shell tilde expansion) 80,687 times on cookies, 942550 (JSON-style SQL) 36,910, 942100 (libinjection SQL) 7,643, 932330 6,776. The fragments 932270 matched are `=~-1` and `|~-1` (only the matched characters were looked at, not the cookies): the rule's character class `[...:->...]` takes in `=`, and would match under PCRE as well, so this reads as the rule set's own behaviour rather than this engine's — **inferred, not checked by running Coraza or libmodsecurity on the same data (unverified)**.
- **The semantic layer**: 14,230 requests (1.37%) have a high-confidence semantic finding, and on 17,063 the two layers agree (PL1). `combine` and `block` block next to nothing more (`block` one request), because the rules block those requests already. Put differently, **the semantic layer alone would block at most 1.37%, the rules alone about 15.8% (score blocks)**; but `combine` never makes the rules block less, so as designed, adding the semantic layer does not lower false positives.

### 调整之后 / After tuning

同一份数据、同一规则集、PL1、只看规则，每行一次全量：

| 调整 / Tuning | 被拦 / Blocked | 比例 / Rate |
|---|---|---|
| 无（上表）/ None (above) | 280,795 | 26.99% |
| **推荐的默认**：加载 `deploy/crs/mxwaf-defaults.conf`，`allowed_request_content_type` 加上 `text/plain`（这是当时的做法；默认规则现已移除读它的 920420，控制面不再下发，只有 gRPC 路由为自带规则集保留；按类型限制没有逐路由开关，`ambiguousContentType` 与 `unparsedBody` 只管读不懂的，只接受某种格式要用上下文层；本仓库的样例配置没有加载它）/ **Recommended defaults**: loading `deploy/crs/mxwaf-defaults.conf`, `text/plain` in `allowed_request_content_type` (as it was then; the default rules have since dropped 920420, which read it, and the control plane no longer sends it except on gRPC routes, for rule sets of one's own; there is no per-route limit by type, `ambiguousContentType` and `unparsedBody` cover only what cannot be read, and accepting one format alone takes the context layer; this repository's sample configurations do not load it) | 134,377（4d11bca 实测；之后只改了数据集里不到 40 个无括号 JSON 字符串请求体的读法）/ (measured at 4d11bca; since then only how fewer than 40 bodies that are bare JSON strings are read changed) | 12.92% |

`mxwaf-defaults.conf` 做三件事：

- **只有** `text/plain` 的请求体按表单读并检查（规则 4200001）。其他不解析的类型按 `unparsed_body` 处理（表是配 `block` 时测的，现在默认 `record` 放行并记录），表里剩下的 10,204 个就是它们（无类型、`application/csp-report`、各种 protobuf 等）。不要用规则集的 `tx.enforce_bodyproc_urlencoded`：它不看类型，所有不解析的请求体都会改成按表单读，不再被拦。
- Akamai 的 `_abck` 只出现一次、值只由字母数字与 `+/=~|-` 组成、且每串 `|` 后面只跟数字、`-`、`~-` 或结尾时，在这个请求里不交给 932270（规则 4200010）。数据集里 134,257 个 `_abck` 值有 120,432 个符合，其余照常检查。
- IAB 的 `usprivacy` 只出现一次、值是四位的隐私串（如 `1YNN`）时，不交给 942100（规则 4200011）。数据集里 5,253 个值都符合。

Cookie 名由客户端决定，所以条件是值的形状，不是名字：名字对、值不对（例如注入语句）照常检查，出现两次照常检查，形状里没有逗号，按逗号切 Cookie 的后端读不出藏在里面的第二个。这两条是运行期移除目标，语义层在 `block` / `combine` 下也随之不拦这个 Cookie 上的同类发现（`semantic.md` 第 4 节），默认 `record` 本来就只记录。所以形状也不能给该类的语义发现留余地：`|` 后面写不出命令名、路径或 `~/`。一个更宽的早期版本（只看名字、加上 Mixpanel 的 Cookie、全局打开按表单读）误报是 11.11%，但审查实测能绕过，已撤回。

`text/plain` 请求体里有 `{` 或 `[` 时，引擎按 JSON 读给规则，严格解析不了就判为畸形（`engine.md`，`ctl:requestBodyProcessor` 一段）：数据集里的 `text/plain` 请求体 76% 是 JSON，后端常按 JSON 解析，按表单切开时 JSON 转义会把注入藏起来（审查实测）。没有括号但本身是合法 JSON 字符串的也按 JSON 读；其余的按表单读。仍会漏的写法与截断时的行为见 `engine.md`。带括号的普通文本（如 `see [1]`）会被判为畸形，误报已算在表里。

剩下的误报分散在站点各自的参数和 Cookie 上（942550、942100、932130 等），没有能按形状安全排除的大块。

`mxwaf-defaults.conf` does three things:

- **Only** a `text/plain` body is read as a form and inspected (rule 4200001). Every other type that is not parsed goes by `unparsed_body` (the table was measured with `block`; the default is now `record`, passing and recording them): those are the 10,204 left in the table (no type, `application/csp-report`, several protobuf types and others). Do not use the rule set's `tx.enforce_bodyproc_urlencoded`: it does not look at the type, and every body not parsed is then read as a form instead of refused.
- Akamai's `_abck`, when it appears once, its value is only letters, digits and `+/=~|-`, and every run of `|` is followed by a digit, `-`, `~-` or the end, is not given to 932270 for that request (rule 4200010). Of the 134,257 `_abck` values in the data, 120,432 fit; the rest are inspected as usual.
- The IAB `usprivacy` string, when it appears once and is four characters such as `1YNN`, is not given to 942100 (rule 4200011). All 5,253 values in the data fit.

A cookie's name is the client's to choose, so the condition is the value's shape, not the name: the right name with the wrong value (an injection, say) is inspected, a cookie that appears twice is inspected, and neither shape holds a comma, so a backend that splits cookies on commas finds no second cookie inside. Both are runtime target removals, so under `block` / `combine` the semantic layer also stops blocking findings of that kind on that cookie (`semantic.md` section 4); the default, `record`, only records anyway. So the shape must leave no room for semantic findings of that kind either: no command name, path or `~/` can follow a `|`. A wider early version (names only, Mixpanel's cookies too, form reading switched on for everything) gave 11.11%, but review showed it could be got round, and it was withdrawn.

A `text/plain` body holding a `{` or `[` is read as JSON for the rules, and is malformed if it does not parse strictly (`engine.md`, the paragraph on `ctl:requestBodyProcessor`): 76% of the `text/plain` bodies in the data are JSON, backends often parse them as JSON, and cut as a form, JSON escapes hide an injection (measured in review). A body without a bracket that is a valid JSON string is read as JSON too; anything else is read as a form. What is still missed, and what happens when a body is cut short, is in `engine.md`. Ordinary text with brackets (such as `see [1]`) is malformed; those false positives are counted in the table.

What is left is spread over each site's own arguments and cookies (942550, 942100, 932130 and others), with no large part that can be excluded safely by shape.

---

## 3. 局限 / Limits

- 一个数据集、一次运行；录制方式（经代理录下的浏览器流量，头部与 HTTP 版本按 HTTP/1.1 重放）与真实网关看到的不完全一样。
- 没有与其他引擎在同一份数据上对照（差分），见上。
- 数据的许可证只来自仓库页面。

- One data set, one run; the recording (browser traffic captured through a proxy, replayed as HTTP/1.1) is not exactly what a gateway sees.
- No comparison with another engine on the same data (a differential run), see above.
- The data's licence comes from the repository page only.
