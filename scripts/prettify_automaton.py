#!/usr/bin/env python3
"""Re-render a Mealy-machine .dot file (LearnLib/AutomataLib GraphDOT or the
older AALpy output) so edge labels stop overlapping.

Both writers emit one edge per transition and apply no layout tuning, so a
state with several self-loops (or several transitions to the same target)
ends up with multiple overlapping labels stacked on top of each other. This
script merges same (source, target) transitions into a single edge with a
stacked, per-line colored label (green=OK, amber=SA_INVALID_STATE, red=ERROR,
grey=REFUSED/NO_RESPONSE), widens graph spacing, and re-renders to PDF and SVG
via the `dot` CLI. Originals are left untouched; output is written as
<name>_pretty.dot / <name>_pretty.pdf / <name>_pretty.svg next to the input file.

Usage:
    python scripts/prettify_automaton.py <file.dot> [<file.dot> ...]
    python scripts/prettify_automaton.py <directory>   # recurses for *.dot
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

DIGRAPH_RE = re.compile(r'^digraph\s+(\S+)\s*\{')
# AALpy: s0 [label="s0"];   GraphDOT: s0 [shape="circle" label="s0"];
NODE_RE = re.compile(r'^(\S+)\s*\[(?:[^\]]*\s)?label="([^"]*)"[^\]]*\];$')
# AALpy: s0 -> s1 [label="IN/OUT"];   GraphDOT: s0 -> s1 [label="IN / OUT"];
EDGE_RE = re.compile(r'^(\S+)\s*->\s*(\S+)\s*\[label="([^"]*)"\];$')
# GraphDOT's start marker edge carries no label at all.
START_EDGE_RE = re.compile(r'^__start\d+\s*->\s*\S+;$')

# Substring of the OUTPUT half of an "INPUT/OUTPUT" label -> display color.
OUTCOME_COLORS = {
    "ERROR": "#c62828",  # red
    "SA_INVALID_STATE": "#e65100",  # amber
    "REFUSED": "#616161",  # grey - adapter refused / died, not a SUT verdict
    "NO_RESPONSE": "#616161",
}
DEFAULT_COLOR = "#2e7d32"  # green - everything else (OK)
SEVERITY = {DEFAULT_COLOR: 0, OUTCOME_COLORS["SA_INVALID_STATE"]: 1, OUTCOME_COLORS["ERROR"]: 2,
            OUTCOME_COLORS["REFUSED"]: 3}


def classify(label):
    """Map an 'INPUT/OUTPUT' transition label to a display color."""
    output = label.rsplit("/", 1)[-1]
    for marker, color in OUTCOME_COLORS.items():
        if marker in output:
            return color
    return DEFAULT_COLOR


def parse_dot(text):
    """Split an AALpy mealy .dot file into its digraph name, node lines,
    merged transition edges, and everything else (start marker etc.)."""
    name = None
    nodes = []
    passthrough = []
    edges = {}  # (src, dst) -> [label, ...], first-seen order preserved

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line in ("{", "}"):
            continue

        m = DIGRAPH_RE.match(line)
        if m:
            name = m.group(1)
            continue

        if START_EDGE_RE.match(line):
            passthrough.append(line)
            continue

        m = EDGE_RE.match(line)
        if m:
            src, dst, label = m.groups()
            if src.startswith("__start") or label == "":
                passthrough.append(line)
            else:
                # normalise GraphDOT's "IN / OUT" to AALpy's "IN/OUT"
                edges.setdefault((src, dst), []).append(re.sub(r"\s*/\s*", "/", label, count=1))
            continue

        m = NODE_RE.match(line)
        if m:
            nodes.append(line)
            continue

        # e.g. the "__start0 [shape=none, label=""];" marker node
        passthrough.append(line)

    if name is None:
        raise ValueError("could not find a 'digraph <name> {' header")
    return name, nodes, edges, passthrough


def build_edge_label(labels):
    colored = [f'<FONT COLOR="{classify(label)}">{label}</FONT>' for label in labels]
    return "<" + "<BR/>".join(colored) + ">"


def edge_color(labels):
    return max((classify(label) for label in labels), key=lambda c: SEVERITY[c])


def render_pretty_dot(name, nodes, edges, passthrough):
    lines = [f"digraph {name} {{"]
    lines.append("  graph [nodesep=0.6, ranksep=0.9, splines=true];")
    lines.append("  node [fontsize=11];")
    lines.append("  edge [fontsize=10];")
    for node_line in nodes:
        lines.append(f"  {node_line}")
    for (src, dst), labels in edges.items():
        label = build_edge_label(labels)
        color = edge_color(labels)
        lines.append(f'  {src} -> {dst} [label={label}, color="{color}"];')
    for line in passthrough:
        lines.append(f"  {line}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def process_file(dot_path: Path) -> tuple[Path, Path]:
    name, nodes, edges, passthrough = parse_dot(dot_path.read_text())
    pretty_dot_path = dot_path.with_name(dot_path.stem + "_pretty.dot")
    pretty_pdf_path = dot_path.with_name(dot_path.stem + "_pretty.pdf")
    pretty_svg_path = dot_path.with_name(dot_path.stem + "_pretty.svg")

    pretty_dot_path.write_text(render_pretty_dot(name, nodes, edges, passthrough))
    subprocess.run(
        ["dot", "-Tpdf", str(pretty_dot_path), "-o", str(pretty_pdf_path)],
        check=True,
    )
    subprocess.run(
        ["dot", "-Tsvg", str(pretty_dot_path), "-o", str(pretty_svg_path)],
        check=True,
    )
    return pretty_pdf_path, pretty_svg_path


def collect_dot_files(paths):
    files = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            files.extend(sorted(f for f in path.rglob("*.dot") if not f.stem.endswith("_pretty")))
        elif path.is_file():
            files.append(path)
        else:
            print(f"warning: {path} not found, skipping", file=sys.stderr)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "paths",
        nargs="+",
        help="Mealy .dot file(s) (LearnLib or AALpy), or directories to search recursively for *.dot",
    )
    args = parser.parse_args()

    dot_files = collect_dot_files(args.paths)
    if not dot_files:
        print("No .dot files found.", file=sys.stderr)
        sys.exit(1)

    for dot_file in dot_files:
        try:
            pretty_pdf_path, pretty_svg_path = process_file(dot_file)
        except (ValueError, subprocess.CalledProcessError) as exc:
            print(f"error: {dot_file}: {exc}", file=sys.stderr)
            continue
        print(f"{dot_file} -> {pretty_pdf_path}, {pretty_svg_path}")


if __name__ == "__main__":
    main()
