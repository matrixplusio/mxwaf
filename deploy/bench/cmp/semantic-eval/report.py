#!/usr/bin/env python3
# Tables from semantic-eval's output. Payload shapes for the public attack
# samples; for ordinary traffic only counts, collections and short names.
# Usage: python3 -I report.py <sem dir> <payload dir> <gotestwaf dir>
import glob, json, math, os, re, sys
from collections import Counter, defaultdict

sem, payloads = sys.argv[1], sys.argv[2]
KINDS = {"sqli": {"sqli"}, "xss": {"xss"}, "lfi": {"path-traversal", "file-inclusion"}, "rfi": {"file-inclusion"},
         "rce": {"command-injection"}, "ssti": {"template-injection"}}
TAG = {"attack-sqli": "sqli", "attack-xss": "xss", "attack-lfi": "lfi", "attack-rfi": "rfi", "attack-rce": "rce",
       "attack-ssti": "ssti", "attack-injection-java": "ssti"}
POINTS = {0: 5, 1: 5, 2: 5, 3: 4, 4: 3, 5: 2}
SIMS = [(c, f) for c in list(KINDS) + ["全部"] for f in (0.0, 0.5)]


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0, 0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, c - h), min(1, c + h)


def cell(k, n):
    if not n:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{100*k/n:.2f}%（{100*lo:.2f}–{100*hi:.2f}）{k}/{n}"


def norm(loc):
    col, _, name = loc.partition(":")
    if col in ("ARGS", "ARGS_GET", "ARGS_POST"):
        return ("ARGS", name)
    if col in ("ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES"):
        return ("ARGS_NAMES", name)
    if col in ("REQUEST_FILENAME", "REQUEST_BASENAME"):
        return ("PATH", "")
    if col == "XML":
        return ("XML", "")
    return (col, name)


SEEN = {"ARGS", "ARGS_NAMES", "REQUEST_COOKIES", "XML"}
PATHONLY = {"PATH", "FILES"}


def parse(line):
    n, crs, alone, incomplete, found, matches = line.rstrip("\n").split("\t")[:6]
    fs = []
    for x in found.split(";"):
        if x:
            k, c, h = x.split(",")
            fs.append((k, c, bytes.fromhex(h).decode("utf8", "replace")))
    ms = []
    for x in matches.split(";"):
        if x:
            rid, sev, tags, places = x.split(",")
            ms.append((int(rid), int(sev), [t for t in tags.split("|") if t.startswith("attack-")] if tags else [], [bytes.fromhex(p).decode("utf8", "replace") for p in places.split("|") if p]))
    return dict(n=int(n), crs=crs, alone=alone, incomplete=incomplete, found=fs, matches=ms)


def parse_block(r):
    return r["alone"] != "-" and not r["alone"].startswith("semantic:")


def score(r, cls, factor):
    have = {(k, norm(l)) for k, _, l in r["found"]}
    total = 0.0
    for rid, sev, tags, places in r["matches"]:
        if not tags:
            continue
        pts = POINTS.get(sev, 0)
        rule_class = next((TAG[t] for t in tags if t in TAG), None)
        # Each distinct value once: chained links repeat a value under another
        # collection name, and a link on a TX variable scores nothing itself.
        values = list(dict.fromkeys(norm(p) for p in places if not p.startswith("TX:")))
        for col, name in values or [(None, None)]:
            f = 1.0
            if factor < 1 and rule_class and (cls == "全部" or cls == rule_class) and values and not r["incomplete"]:
                seen = col in SEEN or (col in PATHONLY and rule_class in ("lfi", "rfi"))
                if seen and not any((k, (col, name)) in have for k in KINDS[rule_class]):
                    f = factor
            total += pts * f
    return total


def sim_block(r, cls, factor):
    return parse_block(r) or score(r, cls, factor) >= 5


class Tally:
    def __init__(self):
        self.n = 0
        self.crs = 0
        self.high = 0
        self.any = 0
        self.both = 0
        self.crs_only = 0
        self.sem_only = 0
        self.neither = 0
        self.parse = Counter()
        self.kind = Counter()
        self.kind_medium = Counter()
        self.sim = Counter()
        self.mismatch = Counter()
        self.col = Counter()
        self.names = Counter()

    def add(self, r):
        self.n += 1
        crs = r["crs"] != "-"
        high = any(c == "high" for _, c, _ in r["found"])
        self.crs += crs
        self.high += high
        self.any += bool(r["found"])
        self.both += crs and high
        self.crs_only += crs and not high
        self.sem_only += high and not crs
        self.neither += not crs and not high
        if parse_block(r):
            self.parse[r["alone"]] += 1
        for k in {k for k, c, _ in r["found"] if c == "high"}:
            self.kind[k] += 1
        for k in {k for k, c, _ in r["found"] if c == "medium"}:
            self.kind_medium[k] += 1
        for k, c, l in r["found"]:
            col, name = norm(l)
            self.col[(k, c, col)] += 1
            if re.fullmatch(r"[A-Za-z0-9_.\-]{1,32}", name or ""):
                self.names[(k, c, col, name)] += 1
        self.mismatch["same"] += crs != ((score(r, "全部", 1.0) >= 5) or parse_block(r))
        for s in SIMS:
            self.sim[s] += sim_block(r, *s)


def shape(s):
    s = re.sub(r"[0-9]+", "0", s)
    s = re.sub(r"[A-Za-z]+", "a", s)
    return s[:70].replace("|", "\\|").replace("\n", " ").replace("`", "'")


cats = defaultdict(Tally)
deliv = defaultdict(Tally)
falses = defaultdict(Tally)
total = Tally()
shapes = defaultdict(Counter)
examples = {}
print_dir = {}
rows_by_key = {}
keys = set(l.split()[0] + " " + l.split()[1] for l in open(f"{sem}/sample.keys")) if os.path.exists(f"{sem}/sample.keys") else set()
for path in sorted(glob.glob(f"{sem}/true.*.tsv") + glob.glob(f"{sem}/false.*.tsv")):
    base = os.path.basename(path)[:-4]
    kind, cat, d = base.split(".")
    pl = [p.rstrip("\r") for p in open(f"{payloads}/{cat}/{kind}-positives.txt", encoding="utf8", errors="replace").read().split("\n") if p.rstrip("\r")]
    for line in open(path):
        r = parse(line)
        (cats[cat] if kind == "true" else falses[cat]).add(r)
        if kind == "true":
            deliv[(cat, d)].add(r)
            total.add(r)
            crs = r["crs"] != "-"
            high = any(c == "high" for _, c, _ in r["found"])
            if crs != high:
                key = (cat, "CRS 拦、语义没拦" if crs else "语义拦、CRS 没拦")
                sh = shape(pl[r["n"] - 1])
                shapes[key][sh] += 1
                examples.setdefault((key, sh), pl[r["n"] - 1])
        if f"{base} {r['n']}" in keys:
            rows_by_key[f"{base} {r['n']}"] = r

legit = Tally()
for line in open(f"{sem}/legit.tsv"):
    r = parse(line)
    legit.add(r)
    k = f"legit {r['n']}"
    if k in keys:
        rows_by_key[k] = r

out = print
out("## 校验\n")
out(f"- 模拟系数 1 与真实 CRS 裁决不一致的请求：正常流量 {legit.mismatch['same']}/{legit.n}，攻击 {total.mismatch['same']}/{total.n}。\n")
for name in ("alone", "crs"):
    if not os.path.exists(f"{sem}/gw-{name}.json.sample.hexl.stopped"):
        continue
    stopped = {int(l.split()[0]): l.split()[1] for l in open(f"{sem}/gw-{name}.json.sample.hexl.stopped")}
    diff = Counter()
    n = 0
    field = name
    for i, line in enumerate(open(f"{sem}/sample.keys"), 1):
        key = " ".join(line.split()[:2])
        r = rows_by_key.get(key)
        if not r:
            continue
        n += 1
        eng = r[field] != "-"
        gw = i in stopped
        if eng != gw:
            diff[("引擎拦、网关放" if eng else f"网关拦（{stopped.get(i)}）、引擎放")] += 1
    out(f"- 网关对照（{'语义单独' if name == 'alone' else 'CRS'}）：抽样 {n} 条，不一致 {sum(diff.values())}：{dict(diff)}")
out("\n## 攻击样本：语义层单独与 CRS（WAF-Payload-Collection）\n")
out("「语义高」= 有 high 发现（semantic block 下会拦）；「语义任一」含 medium（block 下不拦）。交集差集按「语义高」与 CRS PL1 比。\n")
out("| 类别 | 语义高 | 语义任一 | CRS PL1 | 两者都拦 | 只 CRS | 只语义高 | 都没拦 |\n|---|---|---|---|---|---|---|---|")
for c, t in sorted(cats.items()):
    out(f"| {c} | {cell(t.high,t.n)} | {cell(t.any,t.n)} | {cell(t.crs,t.n)} | {t.both} | {t.crs_only} | {t.sem_only} | {t.neither} |")
out(f"| 合计 | {cell(total.high,total.n)} | {cell(total.any,total.n)} | {cell(total.crs,total.n)} | {total.both} | {total.crs_only} | {total.sem_only} | {total.neither} |")
out("\n按发送方式：\n\n| 类别 | 方式 | 语义高 | CRS PL1 |\n|---|---|---|---|")
for (c, d), t in sorted(deliv.items()):
    out(f"| {c} | {d} | {cell(t.high,t.n)} | {cell(t.crs,t.n)} |")
out("\n按分析器（请求数，一条请求可多个）：\n")
ks = sorted({k for t in cats.values() for k in list(t.kind) + list(t.kind_medium)})
out("| 类别 | " + " | ".join(f"{k} 高/中" for k in ks) + " |\n|---|" + "---|" * len(ks))
for c, t in sorted(cats.items()):
    out(f"| {c} | " + " | ".join(f"{t.kind[k]}/{t.kind_medium[k]}" for k in ks) + " |")
out("\n语义单独跑时的解析层拒绝（不计入语义高）：\n")
for c, t in sorted(cats.items()):
    if t.parse:
        out(f"- {c}：{dict(t.parse)}")
out("\n样本集自带的正常载荷：\n\n| 类别 | 语义高 | 语义任一 | CRS PL1 |\n|---|---|---|---|")
for c, t in sorted(falses.items()):
    out(f"| {c} | {cell(t.high,t.n)} | {cell(t.any,t.n)} | {cell(t.crs,t.n)} |")
out("\n## 样本形状\n\n形状：字母段记 a，数字段记 0，截 70 字符。每类前 20 种，次数是请求数（含三种发送方式）。\n")
for key in sorted(shapes):
    out(f"### {key[0]} / {key[1]}（共 {sum(shapes[key].values())}）\n\n| 次数 | 形状 |\n|---|---|")
    for sh, c in shapes[key].most_common(20):
        out(f"| {c} | `{sh}` |")
    out("")
out("## 正常流量（open-appsec，" + str(legit.n) + " 条）\n")
out(f"- 语义高（block 下拦）：{cell(legit.high,legit.n)}")
out(f"- 语义任一（含 medium）：{cell(legit.any,legit.n)}")
out(f"- CRS PL1：{cell(legit.crs,legit.n)}")
out(f"- 两者都拦 {legit.both}，只 CRS {legit.crs_only}，只语义高 {legit.sem_only}，都没拦 {legit.neither}")
out(f"- 语义单独跑时解析层拒绝（与语义发现无关）：{dict(legit.parse)}\n")
out("按分析器：\n\n| 分析器 | 高（请求数） | 高比例 | 中（请求数） |\n|---|---|---|---|")
for k in sorted(set(legit.kind) | set(legit.kind_medium)):
    out(f"| {k} | {legit.kind[k]} | {cell(legit.kind[k],legit.n)} | {legit.kind_medium[k]} |")
out("\n按分析器和位置（发现数，不是请求数）：\n\n| 分析器 | 把握 | 位置 | 发现数 |\n|---|---|---|---|")
for (k, c, col), v in sorted(legit.col.items(), key=lambda x: -x[1]):
    out(f"| {k} | {c} | {col} | {v} |")
out("\n高把握发现最多的名字（只列形如标识符的名字）：\n\n| 分析器 | 位置 | 名字 | 发现数 |\n|---|---|---|---|")
top = [(key, v) for key, v in legit.names.items() if key[1] == "high"]
for (k, c, col, name), v in sorted(top, key=lambda x: -x[1])[:25]:
    out(f"| {k} | {col} | {name} | {v} |")

out("\n## 打折模拟（PL1，阈值 5）\n")
out("对象：规则按标签分类（sqli、xss、lfi、rfi、rce、ssti，attack-injection-java 归 ssti）。值在语义层看过的位置（ARGS、ARGS_NAMES、Cookie、XML；路径和文件名只算 lfi、rfi），该值上没有同类发现（高或中），请求没有预算或解码未完成信号时，这条规则在该值上的分数乘系数。其他规则和位置不动。解析层拒绝照旧。\n")
cs = sorted(cats)
out("| 模拟 | 正常流量误报 | 攻击检出 | " + " | ".join(cs) + " |\n|---|---|---|" + "---|" * len(cs))
out(f"| 不打折（实测 CRS） | {cell(legit.crs,legit.n)} | {cell(total.crs,total.n)} | " + " | ".join(f"{100*cats[c].crs/cats[c].n:.2f}%" for c in cs) + " |")
for s in SIMS:
    out(f"| {s[0]} × {s[1]} | {cell(legit.sim[s],legit.n)} | {cell(total.sim[s],total.n)} | " + " | ".join(f"{100*cats[c].sim[s]/cats[c].n:.2f}%" for c in cs) + " |")
