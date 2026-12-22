#!/usr/bin/env python3
# Tests of gen-place.py and gates.py, standard library only:
#   python3 -I deploy/bench/cmp/semantic-eval/test_tools.py
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


place = load("gen_place", "gen-place.py")
gates = load("gates", "gates.py")


def decode(hexl):
    """method, target, body, headers of one hexl line."""
    fields = hexl.rstrip("\n").split(" ")
    method, target, body = (bytes.fromhex(f) for f in fields[:3])
    headers = []
    for pair in fields[3:]:
        name, value = pair.split(":")
        headers.append((bytes.fromhex(name), bytes.fromhex(value)))
    return method, target, body, headers


def header(headers, name):
    return [v for k, v in headers if k == name]


class GenPlace(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.src = os.path.join(self.dir.name, "src")
        os.makedirs(self.src)
        self.out = os.path.join(self.dir.name, "out")

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        path = os.path.join(self.src, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        return path

    def run_gen(self, sources, *extra):
        argv = ["--out", self.out, "--heldout", "0.5"] + list(extra)
        for s in sources:
            argv += ["--source", *s]
        with redirect_stdout(io.StringIO()):
            place.main(argv)

    def labels(self):
        with open(os.path.join(self.out, "labels.tsv"), encoding="utf-8") as f:
            return [l.rstrip("\n").split("\t") for l in f if not l.startswith("#")]

    def lines(self, stem):
        with open(os.path.join(self.out, stem + ".hexl"), encoding="ascii") as f:
            return f.readlines()

    def test_the_payload_lands_unchanged_in_every_place(self):
        payload = "1' or '1'='1 & <b>é"
        path = self.write("p.txt", payload + "\n")
        self.run_gen([("t", "sqli", "lines", path)], "--heldout", "0")
        got = {}
        for stem, n, dataset, category, where, split, _ in self.labels():
            self.assertEqual((dataset, category, split), ("t", "sqli", "dev"))
            got[where] = decode(self.lines(stem)[int(n) - 1])
        self.assertEqual(set(got), set(place.PLACES))
        enc = payload.encode()
        self.assertEqual(got["get"][1], b"/search?q=" + urllib.parse.quote_plus(enc, safe="").encode())
        self.assertEqual(got["form"][0], b"POST")
        self.assertEqual(json.loads(got["json"][2])["q"], payload)
        self.assertIn(b"&amp;", got["xml"][2])
        self.assertIn(b"&lt;b&gt;", got["xml"][2])
        self.assertEqual(header(got["cookie-raw"][3], b"cookie"), [b"sid=abc123; q=" + enc])
        self.assertEqual(header(got["ua"][3], b"user-agent"), [enc])
        self.assertEqual(header(got["xhdr"][3], b"x-q"), [enc])
        self.assertEqual(len(header(got["ua"][3], b"user-agent")), 1)
        for where in ("cookie-enc", "referer"):
            value = got[where][3][-1][1].split(b"q=", 1)[1]
            self.assertEqual(urllib.parse.unquote_to_bytes(value), enc, where)
            self.assertFalse(b"'" in value or b" " in value, where)

    def test_a_payload_has_one_split_in_every_place_and_heldout_goes_apart(self):
        path = self.write("p.txt", "".join(f"payload {i}\n" for i in range(200)))
        self.run_gen([("t", "xss", "lines", path)], "--place", "get", "--place", "ua")
        rows = self.labels()
        by_hash = {}
        for stem, n, _, _, where, split, digest in rows:
            by_hash.setdefault(digest, set()).add(split)
            self.assertEqual(stem.endswith(".heldout"), split == "heldout")
            self.assertTrue(stem.startswith(f"t.{where}"))
        self.assertTrue(all(len(s) == 1 for s in by_hash.values()))
        held = sum(1 for s in by_hash.values() if s == {"heldout"})
        self.assertTrue(60 < held < 140, held)
        # Every label line points at a line that exists, and back.
        for stem in {r[0] for r in rows}:
            self.assertEqual(len(self.lines(stem)), sum(1 for r in rows if r[0] == stem))
        # The same seed gives the same split; another seed another.
        first = sorted({r[6] for r in rows if r[5] == "heldout"})
        self.run_gen([("t", "xss", "lines", path)], "--place", "get")
        self.assertEqual(first, sorted({r[6] for r in self.labels() if r[5] == "heldout"}))
        self.run_gen([("t", "xss", "lines", path)], "--place", "get", "--seed", "other")
        self.assertNotEqual(first, sorted({r[6] for r in self.labels() if r[5] == "heldout"}))

    def test_a_payload_has_one_split_in_every_data_set(self):
        text = "".join(f"shared {i}\n" for i in range(300))
        a = self.write("a.txt", text)
        b = self.write("b.txt", text)
        self.run_gen([("a", "sqli", "lines", a), ("b", "xss", "lines", b)], "--place", "get")
        splits = {}
        for _, _, dataset, _, _, split, digest in self.labels():
            splits.setdefault(digest, {})[dataset] = split
        self.assertEqual(len(splits), 300)
        for by_set in splits.values():
            self.assertEqual(set(by_set), {"a", "b"})
            self.assertEqual(by_set["a"], by_set["b"])

    def test_formats(self):
        urls = self.write("u.txt", "# comment\n\n1%27+or+1%3D1\n%3Cscript%3E\n")
        self.assertEqual(list(place.payloads("url-lines", urls)), ["1' or 1=1", "<script>"])
        data = self.write("d.json", json.dumps([
            {"pattern": "a", "type": "sqli"}, {"pattern": "b", "type": "valid"}, {"pattern": 3, "type": "sqli"}
        ]))
        self.assertEqual(list(place.payloads("json:pattern:type=sqli", data)), ["a"])
        self.assertEqual(list(place.payloads("json:pattern", data)), ["a", "b"])
        raw = self.write("r.txt", "# kept\r\nx\n\n")
        self.assertEqual(list(place.payloads("lines", raw)), ["# kept", "x"])

    def test_no_payload_reaches_the_labels(self):
        path = self.write("p.txt", "UNIQUE-PAYLOAD-MARKER\n")
        self.run_gen([("t", "sqli", "lines", path)])
        with open(os.path.join(self.out, "labels.tsv"), encoding="utf-8") as f:
            self.assertNotIn("UNIQUE-PAYLOAD-MARKER", f.read())

    def test_bad_arguments_are_refused(self):
        path = self.write("p.txt", "x\n")
        for sources in ([("t", "sql", "lines", path)], [("a.b", "sqli", "lines", path)]):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                self.run_gen(sources)


def eval_line(n, rules="-", final="-", switched="-", us=10, sus="-", high="", anyc=""):
    return f"{n}\t{rules}\t-\t\t\t\t{final}\t{switched}\t{us}\t{sus}\t{high}\t{anyc}\n"


class Gates(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = self.dir.name
        self.d = d
        os.makedirs(os.path.join(d, "eval"))
        with open(os.path.join(d, "labels.tsv"), "w") as f:
            f.write("# header\n")
            for n in range(1, 5):
                f.write(f"s.get\t{n}\ts\tsqli\tget\tdev\t{n:016x}\n")
            f.write("s.get.heldout\t1\ts\tsqli\tget\theldout\tffff\n")
        with open(os.path.join(d, "eval", "s.get.tsv"), "w") as f:
            # CRS blocks 3 of 4; the layer is certain of 3 of 4.
            f.write(eval_line(1, "rule:949110", "rule:949110", "semantic:sqli", 10, 12, "sqli", "sqli"))
            f.write(eval_line(2, "rule:949110", "rule:949110", "semantic:sqli", 10, 12, "sqli", "sqli"))
            f.write(eval_line(3, "rule:949110", "rule:949110", "-", 10, 12, "", "sqli"))
            f.write(eval_line(4, "-", "-", "semantic:sqli", 10, 12, "sqli", "sqli"))
        with open(os.path.join(d, "eval", "s.get.heldout.tsv"), "w") as f:
            f.write(eval_line(1, "rule:949110", "rule:949110", "semantic:sqli", 10, 12))
        with open(os.path.join(d, "legit.tsv"), "w") as f:
            for n in range(1, 10001):
                f.write(eval_line(n, "rule:949110" if n <= 100 else "-", "-", "-", 10, 11, "sqli" if n == 1 else ""))
            f.write(f"10001\tunsent\tunsent\t\t\t\tunsent\n")
        with open(os.path.join(d, "attrib.tsv"), "w") as f:
            for n in range(1, 10001):
                if n <= 100:
                    f.write(f"{n}\trule:949110\tsqli,protocol\t{'sqli,' if n <= 60 else ''}injection,all\n")
                else:
                    f.write(f"{n}\t-\t\t\n")
            f.write("10001\tunsent\t\t\n")
        with open(os.path.join(d, "demo.tsv"), "w") as f:
            f.write(eval_line(1))

    def tearDown(self):
        self.dir.cleanup()

    def run_report(self, *extra):
        d = self.d
        argv = ["--labels", f"{d}/labels.tsv", "--eval", f"{d}/eval", "--legit", f"{d}/legit.tsv",
                "--attrib", f"{d}/attrib.tsv", "--benign", f"demo={d}/demo.tsv"] + list(extra)
        buf = io.StringIO()
        with redirect_stdout(buf):
            gates.main(argv)
        return buf.getvalue()

    def test_the_table(self):
        text = self.run_report()
        g1 = [l for l in text.splitlines() if l.startswith("| sqli | s | get |")]
        self.assertEqual(len(g1), 2)
        # dev: semantic 3/4 against CRS 3/4 passes; held-out 0/1 against 1/1 fails, reported apart.
        self.assertIn("75.00%", g1[0])
        self.assertTrue(g1[0].endswith("过 pass |"))
        self.assertTrue(g1[1].endswith("不过 fail |"))
        # G2: CRS caused 60, the layer 1 of 10000 = 0.01% <= 0.05% and <= 12.
        g2 = [l for l in text.splitlines() if l.startswith("| sqli | 60 ")]
        self.assertEqual(len(g2), 1, text)
        self.assertTrue(g2[0].endswith("过 pass |"))
        # G4: 4 of 5 blocked before and after (one lost, one gained).
        self.assertIn("| 攻击检出 detection | 80.00%", text)
        self.assertIn("过 pass", text.split("## G4")[1].split("## G5")[0])
        # G5: 12 against 10 at p50 fails.
        self.assertIn("不过 fail", text.split("## G5")[1])
        self.assertIn("| sqli | 100 | 60 (0.6000%) | 60.00% |", text)
        self.assertIn("| all | — | 100 (1.0000%) | 100.00% |", text)
        self.assertIn("证明力有限", text)

    def test_a_stricter_bound_fails_g2(self):
        text = self.run_report("--max-fp", "0.00005")
        g2 = [l for l in text.splitlines() if l.startswith("| sqli | 60 ")]
        self.assertTrue(g2[0].endswith("不过 fail |"))

    def test_g1_reports_the_switched_verdict_apart(self):
        text = self.run_report()
        g1 = [l for l in text.splitlines() if l.startswith("| sqli | s | get |")]
        # dev: a certain finding on 3 of 4, the switched run blocks 3 of 4 too
        # (one of them without a certain finding: line 1, 2 and 4).
        self.assertIn("| 75.00% (30.06–95.44) 3/4 | 100.00%", g1[0])
        self.assertEqual(g1[0].count("3/4"), 3)

    def test_legit_and_attrib_are_matched_line_by_line(self):
        # Same count, other lines: a shifted file.
        path = os.path.join(self.d, "attrib.tsv")
        with open(path) as f:
            lines = f.readlines()
        lines[0], lines[150] = lines[150].replace("151\t", "1\t", 1), lines[0].replace("1\t", "151\t", 1)
        with open(path, "w") as f:
            f.writelines(lines)
        with self.assertRaises(SystemExit):
            self.run_report()

    def test_outputs_that_do_not_match_the_labels_stop_it(self):
        with open(os.path.join(self.d, "eval", "s.get.tsv"), "w") as f:
            f.write(eval_line(1))
        with self.assertRaises(SystemExit):
            self.run_report()


if __name__ == "__main__":
    unittest.main()
