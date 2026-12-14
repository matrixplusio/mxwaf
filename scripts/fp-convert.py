#!/usr/bin/env python3
#
# Converts the open-appsec WAF comparison project's Legitimate dataset (JSON
# files, Apache-2.0) into the line format crates/engine/tests/false_positives.rs
# reads: one request per line, fields separated by spaces, each field hex:
#
#   <method> <target> <body> <name>:<value> <name>:<value> ...
#
# Hex keeps any byte inside its field. The dataset is recorded browsing and
# carries session cookies: this script prints counts only, never a request.
# 数据集录自真实浏览，带会话 Cookie：本脚本只打印计数，不打印任何请求内容。
#
# 用法 / Usage:
#   python3 -I scripts/fp-convert.py <Legitimate directory> <out file>
#
# Standard library only; reads the directory, writes one file, no network.
# Anything that is not the expected shape is an error, not skipped.

import json
import os
import sys


def hexed(text):
    if not isinstance(text, str):
        raise ValueError(f"expected a string, got {type(text).__name__}")
    # The JSON holds text; the bytes on the wire were its UTF-8.
    return text.encode("utf-8", "surrogatepass").hex()


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: fp-convert.py <Legitimate directory> <out file>")
    source, target = sys.argv[1], sys.argv[2]
    names = sorted(n for n in os.listdir(source) if n.endswith(".json"))
    if not names:
        sys.exit(f"{source}: no .json files")
    requests = 0
    with open(target, "w", encoding="ascii") as out:
        for name in names:
            with open(os.path.join(source, name), encoding="utf-8") as f:
                records = json.load(f)
            if not isinstance(records, list):
                sys.exit(f"{name}: not a list of requests")
            for index, record in enumerate(records):
                try:
                    if set(record) != {"method", "url", "headers", "data"}:
                        raise ValueError(f"fields {sorted(record)}")
                    if not isinstance(record["headers"], dict):
                        raise ValueError("headers is not an object")
                    fields = [hexed(record["method"]), hexed(record["url"]), hexed(record["data"])]
                    fields += [
                        hexed(key) + ":" + hexed(value)
                        for key, value in record["headers"].items()
                    ]
                except ValueError as error:
                    sys.exit(f"{name}: request {index}: {error}")
                out.write(" ".join(fields) + "\n")
                requests += 1
    print(f"{len(names)} files, {requests} requests")


if __name__ == "__main__":
    main()
