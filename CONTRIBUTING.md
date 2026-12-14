# 贡献指南 / Contributing

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

---

## 快速开始 / Quick start

```sh
make hooks     # 安装提交前与推送前的检查 / install the pre-commit and pre-push checks
make test      # 完整闸门：格式、静态检查、测试、内容扫描、依赖漏洞
               # the full gate: formatting, lints, tests, content scan, dependency audit
```

需要 Rust，版本由 `rust-toolchain.toml` 钉住。依赖漏洞检查需要 `cargo-audit`（`cargo install cargo-audit --locked`）；没装时 `make test` 会失败，不会跳过。测试语料（OWASP 核心规则集）由 `make test` 自动取回，钉在固定提交上。

Rust is required, at the version pinned in `rust-toolchain.toml`. The dependency audit needs `cargo-audit` (`cargo install cargo-audit --locked`); without it `make test` fails rather than skipping the check. The test corpus (the OWASP Core Rule Set) is fetched automatically by `make test` and pinned to a fixed commit.

---

## 分支与提交 / Branches and commits

- `main` 是可发布的主干；`dev` 是集成分支；具体工作从 `dev` 切出功能分支。
- 一个任务一个提交。分支上的过程提交随意，合回 `dev` 前压成一条（`git merge --squash`）。只有跨模块的大改动才拆成多个提交，且每个提交自身要能编译、能通过测试。
- `dev` 攒够一个完整单元再合入 `main`，不要每做完一件小事就走一遍。
- 目前由维护者直接提交，不使用合并请求。面向外部贡献者的流程会在首次公开发布前补充到这里。

- `main` is the releasable trunk; `dev` is the integration branch; work happens on feature branches cut from `dev`.
- One task, one commit. Commit freely on a branch, then squash into a single commit when merging back into `dev` (`git merge --squash`). Only a large cross-module change is split into several commits, and each of them must build and pass the tests on its own.
- `dev` is merged into `main` once a complete unit has accumulated, not after every small change.
- For now maintainers commit directly and merge requests are not used. A process for outside contributors will be added here before the first public release.

### 提交信息 / Commit messages

格式为 `<type>: 中文说明 / English summary`，一行，不超过 72 个显示列（一个汉字占两列）。`type` 取 `feat`、`fix`、`refactor`、`docs`、`test`、`chore` 之一。

正文可有可无；有就只写「为什么」，不复述改了哪些文件。

The format is `<type>: 中文说明 / English summary`, on one line of at most 72 display columns (a Chinese character counts as two). `type` is one of `feat`, `fix`, `refactor`, `docs`, `test`, `chore`.

A body is optional; if present it explains why, and does not restate which files changed.

---

## 合并前的要求 / Before merging

1. `make test` 通过。它是唯一的闸门，没有「大概能过」。
2. 没有实际运行过的检查，不得写成「已通过」。
3. 文档与代码一起改：行为变了而 README、设计文档或本文件没跟上，这个任务就没有完成。
4. 涉及规则解析、规则执行、请求体解析、裁决逻辑、鉴权的改动，合并前要由没有参与实现的人做一次独立审查。审查重点是三类问题：
   - 会让真实攻击检测不到或被降级的路径；
   - 把推断或过期数据当作事实使用的地方；
   - 出错、未配置或停用时默认放行且不可见的地方。

   高危发现要么修掉，要么写明接受的理由，然后才能合并。
5. 引擎的行为改动要跑规则集回归测试与差分测试，通过率不得下降。

1. `make test` passes. It is the only gate; there is no "probably fine".
2. A check that was not actually run must not be reported as passed.
3. Documentation changes with the code: if behaviour changed and the README, the design document or this file did not follow, the task is not finished.
4. A change to rule parsing, rule evaluation, body parsing, verdict logic or authentication is reviewed independently before merging, by someone who did not write it. The review looks for three kinds of problem:
   - paths that let a real attack go undetected or be downgraded;
   - places where an inference or stale data is used as fact;
   - places that allow traffic by default, invisibly, on error, when unconfigured or when disabled.

   A high-severity finding is either fixed or explicitly accepted with a stated reason before the merge.
5. A change to engine behaviour runs the rule-set regression and differential tests; the pass rate must not drop.

---

## 改动尺度 / Scope of a change

- 只改任务需要的地方。不顺手重构相邻代码，不升级无关依赖。
- 不为不可能发生的情况写处理代码，不写目前没人用的功能。
- 每一行改动都应该能追溯到这个任务的需求。

- Change only what the task requires. Do not refactor neighbouring code or upgrade unrelated dependencies along the way.
- Do not handle situations that cannot occur, and do not add features nobody uses yet.
- Every changed line should trace back to the task's requirement.

---

## 编码规范 / Coding conventions

### Rust

- 禁止 `unsafe`（工作区 lint 设为 `forbid`）。规则引擎与代理同进程运行，内存错误会带崩整个代理。
- 处理不可信输入的路径上不得 panic：不用 `unwrap`、`expect`、会越界的下标与会溢出的算术；用返回错误或饱和运算代替。
- 不允许静默丢弃。解析不了的、不认识的、不支持的，一律进入诊断或错误，不得跳过后当作成功。
- 值以字节处理，不先转换成字符串；有损转换会让二进制内容与字节级检测失真。
- 正则与其它模式在加载时编译，请求路径上不得编译。
- 所有随输入增长的结构都要有上限：大小、数量、深度、耗时。
- 注释只写「为什么这么写」，用英文；不解释代码本身已经说清楚的事。
- 测试名描述行为，不描述实现。安全相关的性质必须有测试钉住，而且要有反例：只测「应该命中」不测「不应该命中」的测试不算数。

- `unsafe` is forbidden (the workspace lint is set to `forbid`). The rule engine shares a process with the proxy; a memory error takes the whole proxy down.
- No panics on paths that handle untrusted input: no `unwrap`, `expect`, unchecked indexing or overflowing arithmetic; return an error or use saturating operations instead.
- Nothing is dropped silently. Anything that cannot be parsed, is not recognised or is not supported becomes a diagnostic or an error; it is never skipped and reported as success.
- Values are handled as bytes and not converted to strings first; a lossy conversion distorts binary content and byte-level checks.
- Regular expressions and other patterns are compiled at load time, never on the request path.
- Every structure that grows with the input has a bound: size, count, depth, time.
- Comments explain why, in English; they do not restate what the code already says.
- Test names describe behaviour, not implementation. Security-relevant properties must be pinned by tests, including negative cases: a test that only checks what should match, and never what should not, does not count.

### 依赖 / Dependencies

新增依赖前核对：包确实存在、来源与维护者、版本、许可证（只接受宽松许可证，不接受 GPL 系）、是否有已知漏洞、是否带构建脚本或原生代码。能用标准库做到的，不为它引入依赖。`Cargo.lock` 入库。

Before adding a dependency, check that the package exists, who publishes and maintains it, the version, the licence (permissive licences only; no GPL-family licences), known vulnerabilities, and whether it ships a build script or native code. Do not add a dependency for something the standard library can do. `Cargo.lock` is committed.

---

## 发布约束 / What must never be committed

这个仓库是公开的。以下内容不得出现在文件、测试数据或提交信息里：

- 真实的主机名、域名、地址、集群或项目名称；示例请用文档保留地址（`203.0.113.0/24`、`198.51.100.0/24`、`192.0.2.0/24`、`10.0.0.0/16`）和 `example.com`。
- 任何凭证。
- 取自真实生产环境的运行数字。基准测试的数字可以写，但要注明测试条件。

提交前与推送前的钩子会检查这些；它们是兜底，不是许可。用 `--no-verify` 绕过等同于违反本条。

推送到公开托管平台默认被拒绝，需要一份指名具体提交的批准记录，且要推的每个提交都要先通过内容扫描：

```sh
git rev-parse HEAD > .git/push-approval && git push ...
```

This repository is public. The following must not appear in files, test data or commit messages:

- Real host names, domains, addresses, or cluster and project names. Use the documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `10.0.0.0/16`) and `example.com` in examples.
- Any credential.
- Figures taken from a real production environment. Benchmark figures are fine as long as the test conditions are stated.

The pre-commit and pre-push hooks check for these; they are a safety net, not permission. Bypassing them with `--no-verify` is a violation of this section.

A push to a public host is denied by default. It needs an approval record naming the exact commit, and every commit to be pushed must first pass the content scan:

```sh
git rev-parse HEAD > .git/push-approval && git push ...
```

---

## 报告安全问题 / Reporting a security issue

请不要在公开的议题里报告漏洞，尤其是可以绕过检测的方法。私下报告的方法见 [SECURITY.md](SECURITY.md)。

Please do not report vulnerabilities in public issues, especially ways to bypass detection. See [SECURITY.md](SECURITY.md) for how to report privately.
