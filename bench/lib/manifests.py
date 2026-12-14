"""Checks on rendered Kubernetes manifests, stdlib only (run with python3 -I).

  manifests.py check FILE         fail if FILE would create or replace anything
                                  of Gateway API (CRDs or its admission policy)
  manifests.py crds FILE OUT      write only the CustomResourceDefinitions of
                                  FILE to OUT, after the same check
  manifests.py crd-names FILE     print the CRD names in FILE, one per line

The check reads the YAML as text, document by document, which is enough for
what charts render (block-style YAML) and needs no third-party parser. A CRD
fails when its name or spec.group is a Gateway API group, an admission policy
when its name is; vendor CRDs that only mention those groups in descriptions
pass. A chart flag that did not take effect is caught before anything
reaches the cluster.
"""

import re
import sys

GWAPI = re.compile(r"gateway\.networking\.(x-)?k8s\.io")
KIND = re.compile(r"^kind:\s*['\"]?([A-Za-z]+)['\"]?\s*$", re.M)
# metadata.name: two spaces in, after any indented or blank lines (helm leaves
# blank lines where a template rendered nothing).
NAME = re.compile(r"^metadata:[ \t]*\n(?:(?:[ \t]+.*)?\n)*?  name:[ \t]*['\"]?([^'\"\s]+)", re.M)
SPEC_GROUP = re.compile(r"^  group:\s*['\"]?gateway\.networking\.(x-)?k8s\.io", re.M)
POLICIES = {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}


def documents(text):
    for doc in re.split(r"^---[ \t]*$", text, flags=re.M):
        if doc.strip():
            yield doc


def kind(doc):
    m = KIND.search(doc)
    return m.group(1) if m else ""


def name(doc):
    m = NAME.search(doc + "\n")
    return m.group(1) if m else ""


def touches_gwapi(doc):
    k = kind(doc)
    if k == "CustomResourceDefinition":
        return bool(GWAPI.search(name(doc)) or SPEC_GROUP.search(doc))
    if k in POLICIES:
        return bool(GWAPI.search(name(doc)))
    return False


def violations(text):
    return [f"{kind(d)}/{name(d)}" for d in documents(text) if touches_gwapi(d)]


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[2], encoding="utf-8") as f:
        text = f.read()
    if argv[1] in ("check", "crds"):
        bad = violations(text)
        if bad:
            print("refusing: the manifest touches Gateway API: " + ", ".join(bad), file=sys.stderr)
            return 1
    if argv[1] == "check":
        return 0
    if argv[1] == "crds":
        if len(argv) < 4:
            return 2
        crds = [d.strip("\n") for d in documents(text) if kind(d) == "CustomResourceDefinition"]
        with open(argv[3], "w", encoding="utf-8") as f:
            f.write("\n---\n".join(crds) + "\n")
        return 0
    if argv[1] == "crd-names":
        for d in documents(text):
            if kind(d) == "CustomResourceDefinition":
                print(name(d))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
