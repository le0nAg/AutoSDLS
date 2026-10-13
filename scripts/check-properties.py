#!/usr/bin/env python3
"""Reference checker (dry-run, Python): product of a learned Mealy machine (DOT) with every property DFA in
catalogue/properties, shortest witness per violated (property, variant, witness-edge).
Semantics: first matching transition wins; unmatched pairs self-loop; NO_RESPONSE/REFUSED -> LOST.
Usage: python3 scripts/check-properties.py <model.dot> catalogue/properties [sa_lifecycle=Unkeyed key_lifecycle=Active]
The Java DfaPropertyOracle (P4) must reproduce these verdicts; this script is the test oracle for it."""
import sys, re, yaml, glob, os, collections

LOST = {'NO_RESPONSE', 'REFUSED'}

def load_dot(path):
    trans = collections.defaultdict(dict); init = None
    for line in open(path):
        m = re.match(r'\s*(\w+)\s*->\s*(\w+)\s*\[label="([^/]+?)\s*/\s*([^"]+?)"\]', line)
        if m:
            s, t, i, o = m.groups(); trans[s][i.strip()] = (o.strip(), t)
        m = re.match(r'\s*__start\d*\s*->\s*(\w+)', line)
        if m: init = m.group(1)
    return init, trans

def match_out(pat, o):
    if pat == '*': return True
    if pat.startswith('!'): return o != pat[1:]
    return o == pat

def step(dfa, q, i, o, violated):
    if o in LOST: return 'LOST'
    if i not in dfa['alphabet']['inputs']: return q
    for t in dfa['transitions']:
        if t['from'] == q and t['in'] == i and match_out(t['out'], o):
            if t.get('unless_violated') in violated: return 'DESYNC', t
            return t['to'], t
    return q

def check(dfa, init, trans, initial_override=None, violated=()):
    """BFS over product; returns {witness-edge-key: shortest trace} for edges into BAD."""
    # a stateless variant of a lifecycle property (EP-1.r: q0/BAD) ignores the adapter's initial
    # state; a tracker takes it (and a wrong declaration is a loud error, as in the Java checker)
    stateless = all(q == 'q0' for q in dfa['states'] if q not in ('BAD', 'DESYNC', 'LOST'))
    q0 = initial_override if (initial_override and not stateless) else dfa['initial']
    assert q0 in dfa['states'], f"initial state {q0!r} is not one of {dfa['states']}"
    start = (init, q0); seen = {start}; queue = collections.deque([(start, [])]); found = {}
    inputs = sorted({i for s in trans for i in trans[s]})
    while queue:
        (s, q), tr = queue.popleft()
        if q in ('BAD', 'LOST', 'DESYNC'): continue
        for i in inputs:
            o, s2 = trans[s][i]
            r = step(dfa, q, i, o, violated)
            if isinstance(r, tuple): q2, t = r
            else: q2, t = r, None
            trace = tr + [(i, o)]
            if q2 == 'BAD':
                key = (t['from'], t['in'], t['out'], t.get('unless_violated', ''))
                if key not in found: found[key] = trace
                continue
            if (s2, q2) not in seen:
                seen.add((s2, q2)); queue.append(((s2, q2), trace))
    return found

def main():
    dot, pdir = sys.argv[1], sys.argv[2]
    overrides = {}
    for a in sys.argv[3:]:
        if '=' in a: k, v = a.split('='); overrides[k] = v
    init, trans = load_dot(dot)
    run_inputs = {i for s in trans for i in trans[s]}
    props = [yaml.safe_load(open(f)) for f in sorted(glob.glob(os.path.join(pdir, '*.yaml')))]
    results = {}
    todo = []
    for p in props:
        variants = p.get('variants') or {'-': p}
        for vn, v in variants.items():
            name = p['id'] + ('' if vn == '-' else '.' + vn)
            todo.append((name, p, v['dfa']))
    # pass 1: everything that is not an effect variant; pass 2: effect variants, with pass-1 verdicts
    for phase in (1, 2):
        violated = {n for n, (st, _) in results.items() if st == 'VIOLATED'}
        for name, p, dfa in todo:
            if (phase == 1) == name.endswith('.e'): continue
            req = set(dfa['alphabet'].get('requires', dfa['alphabet']['inputs']))
            if not req & run_inputs:
                results[name] = ('NOT_APPLICABLE', None); continue
            found = check(dfa, init, trans, overrides.get(p.get('machine')), violated)
            results[name] = ('VIOLATED' if found else 'HOLDS', found)
    r_violated = set()
    order = ['HOLDS', 'VIOLATED', 'NOT_APPLICABLE']
    for st in order:
        for name, (s, found) in results.items():
            if s != st: continue
            print(f"{s:15} {name}")
            if found:
                for (fr, i, o, uv), trace in found.items():
                    tag = ''
                    if name.endswith('.e'):
                        tag = f"   [success specified only in the target; {uv} holds]" if uv else '   [required success failed]'
                    print(f"      witness {fr} --{i}/{o}-> BAD{tag}")
                    print(f"        trace: " + ' · '.join(f"{a}/{b}" for a, b in trace))
    print(f"\n{len([1 for s,_ in results.values() if s=='VIOLATED'])} violated, "
          f"{len([1 for s,_ in results.values() if s=='HOLDS'])} hold, "
          f"{len([1 for s,_ in results.values() if s=='NOT_APPLICABLE'])} not applicable")
main()
