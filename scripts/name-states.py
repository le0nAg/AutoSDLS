#!/usr/bin/env python3
"""Give the states of a learned Mealy model meaningful names, from the SUT's own readout.

    python3 scripts/name-states.py <model.dot> <labels.json> <out.json> [--md <table.md>]

<labels.json> is what `autosdls ltsmin <model.dot> --adapter <dir> --save-labels <labels.json>`
writes: every state replayed on the SUT by its shortest access sequence and named on each machine
of the adapter's `readout:` block (adapter.yaml). Works for any adapter that declares one.

Naming rule (deterministic, no manual input):
  - a name lists the machines whose value differs between the model's states (all machines when
    none does, e.g. a single-state model), as "<machine> <state>", in the order SA, SA's key, key;
  - a state the SUT does not survive (empty readout, NO_RESPONSE) is named "crashed";
  - states with the same readout get " (1)", " (2)", ... in sN order: the readout does not tell
    them apart, so the model distinguishes something the adapter does not report;
  - a single-state model's state is marked "(the only observable state)": the SUT's answers do not
    reveal its state, the readout only names where the empty access sequence leaves it.

<out.json>: {"model", "machines", "states": {"sN": {"name", "access", "readout"}}}. The optional
markdown table (sN, name, access sequence) is the traceability record for a report.
Label index i is the i-th node declared in the .dot (AutomataLib's DOT parser order); the script
checks that the nodes are declared s0, s1, ... in order and that index 0 is the initial state.
"""
import argparse
import collections
import json
import re
import sys

MACHINE_ORDER = ["sa_lifecycle", "sa_key", "key_lifecycle"]
MACHINE_SHOWN = {"sa_lifecycle": "SA", "sa_key": "SA's key", "key_lifecycle": "key"}
CRASH = "NO_RESPONSE"


def parse_dot(path):
    text = open(path).read()
    nodes = re.findall(r'^\s*(s\d+)\s*\[', text, re.M)
    edges = re.findall(r'^\s*(s\d+)\s*->\s*(s\d+)\s*\[label="([^"]+)"\]', text, re.M)
    start = re.search(r'__start\d+\s*->\s*(s\d+)', text)
    return nodes, edges, start.group(1) if start else nodes[0]


def access_sequences(edges, start):
    inputs = list(dict.fromkeys(l.rsplit(" / ", 1)[0] for _, _, l in edges))
    succ = {(s, l.rsplit(" / ", 1)[0]): d for s, d, l in edges}
    acc, queue = {start: []}, collections.deque([start])
    while queue:
        s = queue.popleft()
        for i in inputs:
            d = succ.get((s, i))
            if d is not None and d not in acc:
                acc[d] = acc[s] + [i]
                queue.append(d)
    return acc


def main():
    ap = argparse.ArgumentParser(description="name learned states from the SUT readout")
    ap.add_argument("model"); ap.add_argument("labels"); ap.add_argument("out")
    ap.add_argument("--md", help="also write a markdown table: state, name, access sequence")
    a = ap.parse_args()
    model, labels_path, out, md = a.model, a.labels, a.out, a.md
    nodes, edges, start = parse_dot(model)
    if nodes != [f"s{k}" for k in range(len(nodes))] or start != "s0":
        sys.exit(f"{model}: nodes not declared s0, s1, ... in order with s0 initial; label indices would not match")
    data = json.load(open(labels_path))
    labels = {f"s{int(k)}": v for k, v in data["labels"].items()}
    machines = sorted(data["machines"], key=lambda m: (MACHINE_ORDER.index(m) if m in MACHINE_ORDER else 99, m))
    alive = [s for s in nodes if s in labels and CRASH not in labels[s].values()]
    varying = [m for m in machines if len({labels[s][m] for s in alive}) > 1] or machines
    base = {}
    for s in nodes:
        if s not in labels:
            base[s] = "unreachable"
        elif s not in alive:
            base[s] = "crashed"
        else:
            base[s] = ", ".join(f"{MACHINE_SHOWN.get(m, m)} {labels[s][m]}" for m in varying)
    groups = collections.defaultdict(list)
    for s in nodes:
        groups[base[s]].append(s)
    acc = access_sequences(edges, start)
    states = {}
    for s in nodes:
        same = groups[base[s]]
        name = base[s] + (f" ({same.index(s) + 1})" if len(same) > 1 else "")
        if len(nodes) == 1:
            name += " (the only observable state)"
        states[s] = {"name": name, "access": acc.get(s), "readout": labels.get(s, {})}
    json.dump({"model": model, "machines": varying, "states": states}, open(out, "w"), indent=1)
    if md:
        with open(md, "w") as f:
            f.write("| state | name | reached by |\n|---|---|---|\n")
            for s, v in states.items():
                seq = " · ".join(f"`{i}`" for i in v["access"]) if v["access"] else "initial state"
                f.write(f"| {s} | {v['name']} | {seq} |\n")
    for s, v in states.items():
        print(f"{s}: {v['name']}")


if __name__ == "__main__":
    main()
