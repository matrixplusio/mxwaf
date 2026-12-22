#!/usr/bin/env python3
# The table of gates G1-G5 for moving a category from the rule set to the
# semantic layer (docs/design/semantic-engine.md, section 9), from the output
# of semantic-eval and crs-attrib. Counts and rates only, never a payload; the
# held-out set is reported apart from the development set.
#
#   python3 -I gates.py --labels DIR/labels.tsv [--labels ...] --eval OUTDIR
#       --legit legit.tsv --attrib attrib.tsv [--benign NAME=demo.tsv ...]
#       [--category sqli ...] [--max-fp 0.0005] [--fp-ratio 0.2]
#
# OUTDIR holds semantic-eval's <file>.tsv for every <file>.hexl that
# gen-place wrote. G4 and G5 need semantic-eval run with the categories
# switched (its last argument); without that they read "not measured".
import argparse
import math
import os
import sys
from collections import defaultdict

PROOF = (
    "证明力有限：攻击样本只用公开带标签集，标签是数据集自带的，没有执行判定；检出读作「对公开已知载荷的覆盖」，"
    "不是真实攻击的检出率。G5 是引擎直调、多线程并发下的单请求耗时，只作相对比较，不是网关压测。\n\n"
    "Limited evidence: attacks are public labelled sets with the labels they come with and no execution "
    "check, so detection means coverage of known payloads, not a detection rate for real attacks. G5 is "
    "per-request time from calling the engine directly under concurrent threads, for comparison only, not "
    "a gateway load test."
)


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def cell(k, n):
    if not n:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.2f}% ({100 * lo:.2f}–{100 * hi:.2f}) {k}/{n}"


def rate(k, n, digits=4):
    return f"{100 * k / n:.{digits}f}%" if n else "n/a"


class Row:
    """One line of semantic-eval's output."""

    __slots__ = ("n", "sent", "rules", "rules_cause", "final", "switched", "final_us", "switched_us", "high", "any")

    def __init__(self, text):
        f = text.rstrip("\n").split("\t")
        self.n = int(f[0])
        self.sent = f[1] != "unsent"
        self.rules = self.sent and f[1] != "-"
        self.rules_cause = f[1]
        self.final = self.sent and len(f) > 6 and f[6] != "-"
        self.switched = None
        self.final_us = self.switched_us = None
        self.high = self.any = frozenset()
        if self.sent and len(f) >= 12:
            if f[7] != "-" or f[9] != "-":
                self.switched = f[7] != "-"
            self.final_us = int(f[8])
            self.switched_us = int(f[9]) if f[9] != "-" else None
            self.high = frozenset(c for c in f[10].split(",") if c)
            self.any = frozenset(c for c in f[11].split(",") if c)


def read_eval(path):
    with open(path, encoding="utf-8") as f:
        rows = {}
        for text in f:
            row = Row(text)
            rows[row.n] = row
    return rows


def read_labels(paths):
    """(file, line) -> (dataset, category, place, split)."""
    labels = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for text in f:
                if text.startswith("#") or not text.strip():
                    continue
                stem, n, dataset, category, place, split, _ = text.rstrip("\n").split("\t")
                labels[(stem, int(n))] = (dataset, category, place, split)
    return labels


def read_attrib(path):
    """Per line number: the verdict's cause, blocked by a rule, groups matched,
    groups whose removal releases it."""
    rows = {}
    with open(path, encoding="utf-8") as f:
        for text in f:
            f4 = text.rstrip("\n").split("\t")
            if f4[1] == "unsent":
                continue
            # Only what a rule blocked: the scan of unreadable bodies blocks
            # without the rules.
            blocked = f4[1].startswith("rule:")
            matched = frozenset(g for g in f4[2].split(",") if g) if len(f4) > 2 else frozenset()
            released = frozenset(g for g in f4[3].split(",") if g) if len(f4) > 3 else frozenset()
            rows[int(f4[0])] = (f4[1], blocked, matched, released)
    return rows


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, int(math.ceil(p * len(values))) - 1)]


def report(args, out=print):
    labels = read_labels(args.labels)
    evals = {}
    for stem in sorted({stem for stem, _ in labels}):
        path = os.path.join(args.eval, stem + ".tsv")
        if not os.path.exists(path):
            sys.exit(f"missing {path}: run semantic-eval on {stem}.hexl")
        evals[stem] = read_eval(path)
    attacks = []  # (dataset, category, place, split, row)
    for (stem, n), (dataset, category, place, split) in labels.items():
        row = evals[stem].get(n)
        if row is None:
            sys.exit(f"{stem}.tsv has no line {n}: the output does not match the labels")
        if row.sent and category != "benign":
            attacks.append((dataset, category, place, split, row))
    categories = args.category or sorted({a[1] for a in attacks})
    legit_rows = {n: r for n, r in read_eval(args.legit).items() if r.sent} if args.legit else {}
    legit = list(legit_rows.values())
    attrib_rows = read_attrib(args.attrib) if args.attrib else {}
    if legit_rows and attrib_rows:
        # Line by line, not only by count: the same rules on the same input
        # give the same verdict in both tools.
        if set(attrib_rows) != set(legit_rows):
            sys.exit("--legit and --attrib do not hold the same lines: not the same input")
        wrong = sum(1 for n, a in attrib_rows.items() if a[0] != legit_rows[n].rules_cause)
        if wrong:
            sys.exit(f"--legit and --attrib disagree on the rules' verdict of {wrong} lines: "
                     "not the same input or not the same rules")
    attrib = [a[1:] for _, a in sorted(attrib_rows.items())]
    benign = {}
    for spec in args.benign or []:
        name, _, path = spec.partition("=")
        benign[name] = [r for r in read_eval(path).values() if r.sent]

    out("# 逐类过门表 / Gate table\n")
    out(PROOF + "\n")
    switched_seen = any(r.switched is not None for *_, r in attacks) or any(
        r.switched is not None for r in legit
    )

    out("## G1 检出 / Detection\n")
    out("每类、每数据集、每种放法：语义单独（该类有高置信发现）对 CRS PL1（规则裁决拦）。"
        "点估计不低于 CRS 才算过，区间为 Wilson 95%。开发集与留出集分开。\n")
    out("Per category, data set and place: the semantic layer alone (a certain finding of the category) "
        "against CRS PL1 (the rules block). Passing needs a point estimate no lower than CRS; Wilson 95% "
        "intervals. Development and held-out sets apart.\n")
    out("「切换后拦」是带切换类别运行时的真实裁决（含持住、排除、预算截断），与「有高置信发现」分开报；没带切换运行时为「未测」。\n")
    out("'Switched blocks' is the actual verdict of the run with categories switched (holds, exclusions and a "
        "spent budget included), reported apart from 'a certain finding'; 'not measured' without that run.\n")
    for split in ("dev", "heldout"):
        groups = defaultdict(list)
        for dataset, category, place, s, row in attacks:
            if s == split and category in categories:
                groups[(category, dataset, place)].append(row)
        out(f"### {split}\n")
        if not groups:
            out("（无样本 / no samples）\n")
            continue
        out("| 类别 category | 数据集 data set | 放法 place | 语义高 semantic high | 语义任一 any | "
            "切换后拦 switched blocks | CRS PL1 | G1 |")
        out("|---|---|---|---|---|---|---|---|")
        for (category, dataset, place), rows in sorted(groups.items()):
            n = len(rows)
            high = sum(category in r.high for r in rows)
            anyf = sum(category in r.any for r in rows)
            crs = sum(r.rules for r in rows)
            ran = [r for r in rows if r.switched is not None]
            switched = cell(sum(r.switched for r in ran), len(ran)) if ran else "未测 not measured"
            verdict = "过 pass" if high * 1.0 >= crs else "不过 fail"
            out(f"| {category} | {dataset} | {place} | {cell(high, n)} | {cell(anyf, n)} | {switched} | "
                f"{cell(crs, n)} | {verdict} |")
        out("")

    out("## G2 误报 / False positives\n")
    n = len(legit)
    limit = f"≤ CRS 该类造成误拦的 {args.fp_ratio:g} 倍，且 ≤ {100 * args.max_fp:g}%"
    out(f"正常流量 {n} 条。CRS 该类造成的误拦 = 去掉该类规则后不再被拦（crs-attrib）。门：语义该类误拦 {limit}；"
        f"示例应用良性集为 0。\n")
    out(f"{n} ordinary requests. A category's false positives caused by CRS are those the rules no longer "
        f"block without that category's rules (crs-attrib). Gate: the semantic layer's for the category at "
        f"most {args.fp_ratio:g} of those and at most {100 * args.max_fp:g}%; none on the demo's benign sets.\n")
    if not (legit and attrib):
        out("未测 / not measured\n")
    else:
        out("| 类别 category | CRS 造成 caused by CRS | 语义高 semantic high | 示例良性 demo | G2 |")
        out("|---|---|---|---|---|")
        for category in categories:
            caused = sum(category in released for b, _, released in attrib if b)
            sem = sum(category in r.high for r in legit)
            demo = sum(category in r.high for rows in benign.values() for r in rows)
            ok = sem <= args.fp_ratio * caused and sem <= args.max_fp * n and demo == 0
            demo_cell = f"{demo}" if benign else "未测"
            out(f"| {category} | {caused} ({rate(caused, n)}) | {sem} ({rate(sem, n)}) | {demo_cell} | "
                f"{'过 pass' if ok and benign else ('不过 fail' if not ok else '待示例集 needs demo')} |")
        out("")

    out("## G3 对抗审查 / Adversarial review\n")
    out("没参与实现的审查者站在攻击者角度找绕过；无未处理的 Critical / High 才算过。由人填写，不由脚本判定。\n")
    out("A reviewer who did not build it looks for bypasses as an attacker; passing needs no Critical or High "
        "left open. Filled in by people, not by this script.\n")
    out("| 类别 category | 审查记录 review | 未处理 C/H open | G3 |\n|---|---|---|---|")
    for category in categories:
        out(f"| {category} | 待填 to fill | 待填 | 待审 pending |")
    out("")

    out("## G4 整体不降 / No overall drop\n")
    if not switched_seen:
        out("未测：semantic-eval 没带切换的类别运行。/ Not measured: semantic-eval was not run with categories switched.\n")
    else:
        rows = [r for *_, r in attacks if r.switched is not None]
        before, after = sum(r.final for r in rows), sum(r.switched for r in rows)
        out("全部攻击集，0.1 裁决（拦截、语义拦）对切换后。/ All attack sets, the 0.1 verdict against the switched one.\n")
        out("| | 切换前 before | 切换后 after | G4 |\n|---|---|---|---|")
        out(f"| 攻击检出 detection | {cell(before, len(rows))} | {cell(after, len(rows))} | "
            f"{'过 pass' if after >= before else '不过 fail'} |")
        lrows = [r for r in legit if r.switched is not None]
        if lrows:
            out(f"| 正常流量误拦（参考）false positives (for reference) | {cell(sum(r.final for r in lrows), len(lrows))} | "
                f"{cell(sum(r.switched for r in lrows), len(lrows))} | |")
        out("")

    out("## G5 性能 / Performance\n")
    times = [(r.final_us, r.switched_us) for r in legit + [a[-1] for a in attacks]
             if r.final_us is not None and r.switched_us is not None]
    if not times:
        out("未测 / not measured\n")
    else:
        out(f"{len(times)} 条请求的单请求检测耗时（微秒）。/ Detection time per request over {len(times)} requests (µs).\n")
        out("| | p50 | p99 | G5 |\n|---|---|---|---|")
        b = [t[0] for t in times]
        s = [t[1] for t in times]
        ok = percentile(s, 0.5) <= percentile(b, 0.5) and percentile(s, 0.99) <= percentile(b, 0.99)
        out(f"| 切换前 before | {percentile(b, 0.5)} | {percentile(b, 0.99)} | |")
        out(f"| 切换后 after | {percentile(s, 0.5)} | {percentile(s, 0.99)} | {'过 pass' if ok else '不过 fail'} |")
        out("")

    if attrib:
        out("## 附：CRS 误拦按规则组归因 / Appendix: the rule set's false positives by group\n")
        blocked = sum(b for b, _, _ in attrib)
        out(f"规则拦下 {blocked}（{rate(blocked, n)}，只算原因是规则的）。「参与」= 该组有规则命中；「单独去掉放行」= 只去掉该组就不再拦；只因连带放开原始扫描的高置信发现才放行的不算（crs-attrib 已剔除）。"
            "一条请求可参与多组；要同时去掉两组才放行的不计入任何一组的单独放行。\n")
        out(f"Rules block {blocked} ({rate(blocked, n)}, counting only blocks a rule caused). 'Matched': a rule of the group matched; "
            "'released': removing that group alone lets it through, not counting a release that only comes from the raw scan's certain finding being released with it (crs-attrib leaves those out). A request may match several groups; one "
            "that needs two groups removed counts as released by neither.\n")
        out("| 组 group | 参与 matched | 单独去掉放行 released | 占误拦 of blocked |\n|---|---|---|---|")
        names = sorted({g for _, m, r in attrib for g in m | r} - {"injection", "all"})
        for name in names + ["injection", "all"]:
            matched = sum(name in m for b, m, _ in attrib if b) if name in names else "—"
            released = sum(name in r for b, _, r in attrib if b)
            out(f"| {name} | {matched} | {released} ({rate(released, n)}) | {rate(released, blocked, 2)} |")
        out("")


def main(argv):
    parser = argparse.ArgumentParser(description="The gate table for one or more categories.")
    parser.add_argument("--labels", action="append", required=True)
    parser.add_argument("--eval", required=True)
    parser.add_argument("--legit")
    parser.add_argument("--attrib")
    parser.add_argument("--benign", action="append", metavar="NAME=TSV")
    parser.add_argument("--category", action="append")
    parser.add_argument("--max-fp", type=float, default=0.0005)
    parser.add_argument("--fp-ratio", type=float, default=0.2)
    report(parser.parse_args(argv))


if __name__ == "__main__":
    main(sys.argv[1:])
