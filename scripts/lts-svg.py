#!/usr/bin/env python3
"""Render an LTS in Aldebaran .aut format (written by `autosdls lts` or a learn run) as SVG.

    python3 scripts/lts-svg.py <model.aut> <out.svg> [--title T] [--dot <model.dot> --names <states.json>]

Every transition is drawn, self-loops included (it is the full LTS); transitions between the same
two states are merged into one edge with one line per action, coloured by the answer as
prettify_automaton.py does. States are the .aut's breadth-first numbers; with --dot and --names
(states JSON from name-states.py) they show the learned model's sN and the state's name. The .aut
and .dot numberings are matched by walking both from their initial states (the LTS is the Mealy
machine with one `input/output` action per edge, so the walk is deterministic). Needs `dot`.
"""
import argparse
import collections
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prettify_automaton import build_edge_label, edge_color  # noqa: E402


def read_aut(path):
    lines = open(path).read().splitlines()
    m = re.match(r'des \((\d+), (\d+), (\d+)\)', lines[0])
    if not m:
        sys.exit(f"{path}: not an Aldebaran .aut file")
    init = int(m.group(1))
    trans = [(int(a), lab, int(b)) for a, lab, b in
             (re.match(r'\((\d+), "(.*)", (\d+)\)', l).groups() for l in lines[1:] if l.strip())]
    return init, trans


def match_dot(aut_init, trans, dot):
    """aut state number -> dot sN, by a joint walk over equal `input/output` actions."""
    text = open(dot).read()
    succ = {(s, re.sub(r"\s*/\s*", "/", l, count=1)): d
            for s, d, l in re.findall(r'^\s*(s\d+)\s*->\s*(s\d+)\s*\[label="([^"]+)"\]', text, re.M)}
    start = re.search(r'__start\d+\s*->\s*(s\d+)', text)
    out = {aut_init: start.group(1) if start else "s0"}
    by_src = collections.defaultdict(list)
    for a, lab, b in trans:
        by_src[a].append((lab, b))
    queue = collections.deque([aut_init])
    while queue:
        a = queue.popleft()
        for lab, b in by_src[a]:
            d = succ.get((out[a], lab))
            if d is None:
                sys.exit(f"{dot}: no transition {out[a]} --{lab}-->; the .aut and .dot are not the same model")
            if b not in out:
                out[b] = d
                queue.append(b)
            elif out[b] != d:
                sys.exit(f"{dot}: .aut state {b} matches both {out[b]} and {d}")
    return out


def main():
    ap = argparse.ArgumentParser(description="render an Aldebaran .aut LTS as SVG")
    ap.add_argument("aut")
    ap.add_argument("svg")
    ap.add_argument("--title", default="")
    ap.add_argument("--dot", help="the learned .dot the .aut was written from (maps state numbers to sN)")
    ap.add_argument("--names", help="states JSON from name-states.py (needs --dot)")
    ap.add_argument("--rankdir", default="LR")
    a = ap.parse_args()

    init, trans = read_aut(a.aut)
    states = sorted({x for t in trans for x in (t[0], t[2])} | {init})
    sn = match_dot(init, trans, a.dot) if a.dot else {}
    names = {k: v["name"] for k, v in json.load(open(a.names))["states"].items()} if a.names else {}
    edges = collections.defaultdict(list)
    for src, lab, dst in trans:
        edges[(src, dst)].append(lab)

    esc = lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lines = [f'digraph lts {{\n rankdir={a.rankdir}; labelloc=t; label="{a.title}"; nodesep=0.6; ranksep=0.9;',
             ' node [shape=box style=rounded fontsize=11]; edge [fontsize=9];']
    for s in states:
        head = f"{s}" + (f" ({sn[s]})" if s in sn else "")
        name = names.get(sn.get(s), "")
        label = esc(head) + "".join(f"<BR/>{esc(p)}" for p in name.split(", ") if p)
        lines.append(f' n{s} [label=<{label}>{" peripheries=2" if s == init else ""}];')
    for (src, dst), labs in edges.items():
        lines.append(f' n{src} -> n{dst} [label={build_edge_label(labs)}, color="{edge_color(labs)}"];')
    lines.append("}")
    dot_src = "\n".join(lines) + "\n"
    subprocess.run(["dot", "-Tsvg", "-o", a.svg], input=dot_src, text=True, check=True)
    print(f"{a.svg}: {len(states)} states, {len(trans)} transitions")


if __name__ == "__main__":
    main()
