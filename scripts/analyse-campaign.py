#!/usr/bin/env python3
"""Anomaly mining over a campaign tree: what the property catalogue does not ask.

  python3 scripts/analyse-campaign.py <campaign dir> [--plan plan.yaml] [--replay [--replay-kinds k1,k2]] [--adapter dir]
                                      [--top 40] [--out <dir>]

Reads every learned model under the directory (a `<stem>.dot` with `<stem>_info.json` next to it,
readout labels from `<stem>_labels.json` or `labels.json` when present) plus the campaign's stress,
validate, discover, compare and diff outputs, and writes ANOMALIES.md + anomalies.json:

  accept-unusable  the readout says the SA is Operational with an Active key, the path there was
                   all-OK, and PROC_VALID is still rejected (configuration accepted, traffic dead)
  recovery         per state, the shortest way back to a state where PROC_VALID is accepted,
                   compared with the provisioning depth from the initial state; excess > 0 means
                   the state costs more to repair than a fresh start ("recovery trap" when the
                   in-place repairs are refused)
  absorbing        a strongly connected set of states with no way out that is not the initial one
  ok-selfloop      a state-changing directive answered OK without leaving the state
  code-split       one input, states with the same readout label, different rejection codes
  composition      the product of two small-tier models (Cartesian on disjoint inputs, synchronous on
                   shared ones) against the mid model of the same target restricted to those inputs:
                   each divergence is coupling between areas that the parts alone do not explain
                   (spec-mandated or not: classify by hand); data-plane divergences after an all-OK
                   prefix rank highest (the accept-then-unusable shape)
  stress / validate / discover / stability / cross-diff  collected from the campaign outputs
  findings         confirmed property witnesses, for completeness

--replay re-runs each accept-unusable, recovery and composition witness on the SUT over the line protocol
(`HELLO/CAPS/RESET/STEP/OBSERVE/QUIT`), recording every status line and the OBSERVE readout after
the last step, so silent failures (no alarm, no log entry) are visible. Candidates are leads, not
findings: the triage column (SUT / harness / monitor / config) is filled by hand."""
import argparse, collections, itertools, json, os, re, subprocess, sys, yaml

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('root')
ap.add_argument('--plan', help='campaign plan (maps runs/<target>/ to adapters for --replay)')
ap.add_argument('--adapter', help='adapter dir for --replay when there is no plan')
ap.add_argument('--replay', action='store_true')
ap.add_argument('--replay-kinds', default='accept-unusable,recovery,composition',
                help='comma list of candidate kinds --replay re-runs')
ap.add_argument('--top', type=int, default=40, help='rows per section in ANOMALIES.md')
ap.add_argument('--out', help='where to write (default: the root)')
args = ap.parse_args()
ROOT = os.path.abspath(args.root)
OUTD = os.path.abspath(args.out or ROOT)

LIFECYCLE = ('CREATE_SA', 'DELETE_SA', 'REKEY_SA', 'START_SA', 'STOP_SA', 'EXPIRE_SA', 'SET_ARSN', 'SET_ARSNW',
             'OTAR', 'ACTIVATE_KEY', 'DEACTIVATE_KEY', 'DESTROY_KEY', 'ERASE_LOG', 'ALARM_RESET')
SINKS = {'NO_RESPONSE', 'REFUSED'}
PROBE = 'PROC_VALID'
base = lambda i: i.split('(')[0]

def load_dot(path):
    trans, init = {}, None
    for line in open(path):
        m = re.match(r'\s*(\w+)\s*->\s*(\w+)\s*\[label="([^/]+?)\s*/\s*([^"]+?)"\]', line)
        if m:
            s, t, i, o = m.groups(); trans.setdefault(s, {})[i.strip()] = (o.strip(), t)
            trans.setdefault(t, {})
        m = re.match(r'\s*__start\d*\s*->\s*(\w+)', line)
        if m: init = m.group(1)
    return init, trans

def bfs(trans, src, ok_only=False, goal=None):
    """Shortest input words from src; returns {state: [(input, output), ...]} or the first path to goal."""
    seen = {src: []}; q = collections.deque([src])
    while q:
        s = q.popleft()
        if goal and goal(s):
            return seen[s]
        for i in sorted(trans.get(s, {})):
            o, t = trans[s][i]
            if o in SINKS or (ok_only and o != 'OK') or t in seen:
                continue
            seen[t] = seen[s] + [(i, o)]; q.append(t)
    return None if goal else seen

def word(p):
    return ' · '.join(f'{i}/{o}' for i, o in p) if p else 'ε'

def labels_for(dot):
    d, stem = os.path.dirname(dot), os.path.basename(dot)[:-4]
    for name in (f'{stem}_labels.json', 'labels.json'):
        p = os.path.join(d, name)
        if os.path.exists(p):
            try:
                lab = json.load(open(p)).get('labels', {})
                return {f's{k}' if not str(k).startswith('s') else k: v for k, v in lab.items()}
            except (OSError, ValueError):
                pass
    return {}

def find_models(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in ('hypotheses', 'validation', 'adapters')]
        for f in files:
            if f.endswith('.dot') and os.path.exists(os.path.join(d, f[:-4] + '_info.json')):
                yield os.path.join(d, f)

# ------------------------------------------------------------------------------- per-model detectors
def operational_active(lab):
    if not lab:
        return None
    sa = lab.get('sa_lifecycle')
    key = lab.get('sa_key', lab.get('key_lifecycle'))
    return sa == 'Operational' and key == 'Active'

def analyse_model(dot):
    init, trans = load_dot(dot)
    if init is None:
        return []
    rel = os.path.relpath(dot, ROOT)
    labels = labels_for(dot)
    inputs = sorted({i for s in trans for i in trans[s]})
    out = []
    reach = bfs(trans, init)
    ok_reach = bfs(trans, init, ok_only=True)
    has_probe = PROBE in inputs
    healthy = {s for s in trans if has_probe and trans[s].get(PROBE, ('',))[0] == 'OK'}

    # accept-unusable
    if has_probe:
        for s in reach:
            if s in healthy or trans[s].get(PROBE, ('',))[0] in SINKS:
                continue
            oa = operational_active(labels.get(s))
            if oa is False:
                continue
            path = ok_reach.get(s)
            if oa is None:          # no readout: the OK-path must end Operational by its own words
                if path is None:
                    continue
                last = [base(i) for i, _ in path if base(i) in ('START_SA', 'STOP_SA', 'EXPIRE_SA', 'DELETE_SA')]
                if not last or last[-1] != 'START_SA':
                    continue
            out.append({'kind': 'accept-unusable', 'model': rel, 'state': s,
                        'evidence': 'readout' if oa else 'path heuristic',
                        'all_ok_path': path is not None,
                        'witness': (path or reach[s]) + [(PROBE, trans[s][PROBE][0])],
                        'score': 3 if (oa and path is not None) else 2 if path is not None else 1})

    # recovery depth (only meaningful with a usable-traffic probe)
    if healthy:
        base_depth = len(bfs(trans, init, goal=lambda x: x in healthy) or []) if init not in healthy else 0
        for s in reach:
            if s in healthy:
                continue
            back = bfs(trans, s, goal=lambda x: x in healthy)
            refused = sorted(i for i, (o, t) in trans[s].items() if base(i) in LIFECYCLE and o != 'OK')
            if back is None:
                out.append({'kind': 'recovery', 'model': rel, 'state': s, 'depth': None, 'excess': None,
                            'refused_here': refused, 'witness': reach[s], 'repair': None, 'score': 3})
                continue
            excess = len(back) - base_depth
            if excess > 0:
                out.append({'kind': 'recovery', 'model': rel, 'state': s, 'depth': len(back), 'excess': excess,
                            'refused_here': refused, 'witness': reach[s], 'repair': back,
                            'score': min(3, 1 + excess // 2)})

    # absorbing SCCs (Tarjan, iterative)
    idx, low, onstk, stk, sccs, n = {}, {}, set(), [], [], [0]
    for v0 in trans:
        if v0 in idx:
            continue
        work = [(v0, iter(sorted(t for o, t in trans[v0].values())))]
        idx[v0] = low[v0] = n[0]; n[0] += 1; stk.append(v0); onstk.add(v0)
        while work:
            v, it = work[-1]
            w = next(it, None)
            if w is not None:
                if w not in idx:
                    idx[w] = low[w] = n[0]; n[0] += 1; stk.append(w); onstk.add(w)
                    work.append((w, iter(sorted(t for o, t in trans[w].values()))))
                elif w in onstk:
                    low[v] = min(low[v], idx[w])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == idx[v]:
                comp = set()
                while True:
                    w = stk.pop(); onstk.discard(w); comp.add(w)
                    if w == v: break
                sccs.append(comp)
    for comp in sccs:
        if init in comp or not (comp & set(reach)):
            continue
        if all(t in comp for s in comp for o, t in trans[s].values()):
            s = min(comp, key=lambda x: len(reach.get(x, [])) if x in reach else 1e9)
            out.append({'kind': 'absorbing', 'model': rel, 'state': s, 'size': len(comp),
                        'witness': reach[s], 'score': 2})

    # OK self-loops on state-changing directives
    loops = [(s, i) for s in reach for i, (o, t) in trans[s].items() if t == s and o == 'OK' and base(i) in LIFECYCLE]
    by_in = collections.Counter(i for _, i in loops)
    for i, c in by_in.items():
        s = min((x for x, y in loops if y == i), key=lambda x: len(reach[x]))
        out.append({'kind': 'ok-selfloop', 'model': rel, 'input': i, 'states': c, 'state': s,
                    'witness': reach[s] + [(i, 'OK')], 'score': 1})

    # rejection-code splits among states with the same readout
    if labels:
        groups = collections.defaultdict(lambda: collections.defaultdict(set))
        for s in reach:
            key = json.dumps(labels.get(s), sort_keys=True)
            for i, (o, t) in trans[s].items():
                if o != 'OK' and o not in SINKS:
                    groups[(key, i)][o].add(s)
        for (key, i), outs in groups.items():
            if len(outs) > 1:
                out.append({'kind': 'code-split', 'model': rel, 'input': i, 'readout': json.loads(key),
                            'outputs': {o: sorted(v) for o, v in outs.items()},
                            'witness': reach[min((x for v in outs.values() for x in v), key=lambda x: len(reach[x]))],
                            'score': 1})
    return out

# ------------------------------------------------------------------------------- campaign outputs
def jload(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None

def rc_of(p):
    try:
        return open(p).read().strip()
    except OSError:
        return None

def collect_outputs(root):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in ('hypotheses',)]
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            if f.endswith('_stress.json') or f == 'stress-cont.json':
                j = jload(p) or {}
                for v in j.get('divergences', []):
                    out.append({'kind': 'stress', 'model': rel, 'state': v.get('state'), 'input': v.get('input'),
                                'expected': v.get('expected'), 'got': v.get('got'), 'repetitions': v.get('repetitions'),
                                'readout': v.get('readout'), 'continuation': f == 'stress-cont.json',
                                'witness': [(a, '?') for a in v.get('access', [])], 'score': 2})
            elif f == 'validate.rc' and rc_of(p) == '1':
                out.append({'kind': 'validate', 'model': rel, 'note': 'DISAGREEMENT: the frozen model and the SUT differ',
                            'score': 2})
            elif f.endswith('_findings.json') and 'hypotheses' not in d:
                j = jload(p) or []
                for x in (j.get('findings', []) if isinstance(j, dict) else j):
                    if isinstance(x, dict) and x.get('confirmedOnSut') or x.get('evidence') == 'REPRODUCED':
                        out.append({'kind': 'finding', 'model': rel, 'monitor': x.get('monitor'),
                                    'classification': x.get('classification'), 'clause': x.get('clauseRef'),
                                    'edge': x.get('edge'),
                                    'witness': list(zip(x.get('inputs', []), x.get('outputs', []))), 'score': 2})
            elif f == 'discovery_report.md':
                rcf = rc_of(os.path.join(os.path.dirname(d), os.path.basename(d) + '.rc'))
                if rcf == '1':
                    out.append({'kind': 'discover', 'model': rel, 'note': 'reproduced discovery finding(s)', 'score': 2})
            elif f.endswith('.rc') and '/diffs/stability/' in p and rc_of(p) == '1':
                out.append({'kind': 'stability', 'model': rel, 'note': 'learner/seed/oracle variants are not equivalent',
                            'score': 1})
            elif f.endswith('.json') and '/diffs/' in p and ('/cross/' in p or '/reset/' in p or '/widening/' in p):
                j = jload(p)
                if not isinstance(j, dict) or 'groups' not in j:
                    continue
                for g in j['groups']:
                    for x in g.get('differences', []):
                        coarse = (x['reference'] == 'OK') != (x['candidate'] == 'OK')
                        out.append({'kind': 'cross-diff' if '/cross/' in p else 'reset-diff' if '/reset/' in p else 'widening',
                                    'model': rel, 'reference': j.get('reference'), 'candidate': j.get('candidate'),
                                    'input': x['input'], 'ref_out': x['reference'], 'cand_out': x['candidate'],
                                    'granularity': 'coarse' if coarse else 'code-only',
                                    'first_step': not g.get('prefix'),
                                    'witness': list(zip(g.get('prefix', []), g.get('prefix_outputs', []))),
                                    'score': (2 if coarse else 1) + (0 if not g.get('prefix') else 0)})
    return out

# ------------------------------------------------------------------------------- composition
DATA_PLANE = ('PROC_', 'APPLY_')

def compose(parts):
    """Product of (init, trans) Mealy machines: an input moves every part that has it; parts that
    share an input and disagree on its output give CONFLICT(...) there."""
    owners = collections.defaultdict(list)
    for k, (_, tr) in enumerate(parts):
        for i in {i for st in tr for i in tr[st]}:
            owners[i].append(k)
    init = tuple(p[0] for p in parts)
    trans, q = {init: {}}, collections.deque([init])
    while q:
        st = q.popleft()
        for i, ks in owners.items():
            nxt, outs = list(st), set()
            for k in ks:
                o, t = parts[k][1][st[k]][i]
                nxt[k] = t; outs.add(o)
            o = outs.pop() if len(outs) == 1 else 'CONFLICT(' + '|'.join(sorted(outs)) + ')'
            t = tuple(nxt)
            trans[st][i] = (o, t)
            if t not in trans:
                trans[t] = {}; q.append(t)
    return init, trans, sorted(owners), sorted(i for i, ks in owners.items() if len(ks) > 1)

def minimal_size(init, trans, inputs):
    S, q = {init}, collections.deque([init])
    while q:
        x = q.popleft()
        for i in inputs:
            t = trans[x][i][1]
            if t not in S:
                S.add(t); q.append(t)
    def partition(signatures):
        ids = {}
        return {x: ids.setdefault(signature, len(ids)) for x, signature in signatures.items()}

    block = partition({x: tuple(trans[x][i][0] for i in inputs) for x in S})
    while True:
        sig = {x: (block[x],) + tuple(block[trans[x][i][1]] for i in inputs) for x in S}
        if len(set(sig.values())) == len(set(block.values())):
            return len(set(block.values()))
        block = partition(sig)

def compose_diff(mid, prod, inputs, limit=200):
    """One shortest witness per diverging (pair state, input) of mid vs product on `inputs`."""
    (mi, mt), (pi, pt) = mid, prod
    start = (mi, pi)
    prev, q, out = {start: None}, collections.deque([start]), []
    while q and len(out) < limit:
        pr = q.popleft()
        for i in inputs:
            om, tm = mt[pr[0]][i]
            op, tp = pt[pr[1]][i]
            if om != op and not (om in SINKS and op.startswith('CONFLICT') and om in op):
                w, x = [], pr
                while prev[x] is not None:
                    x, a, o = prev[x]; w.append((a, o))
                out.append((w[::-1], i, om, op, pr))
                continue
            n = (tm, tp)
            if om not in SINKS and n not in prev:      # past a harness refusal nothing is comparable
                prev[n] = (pr, i, om); q.append(n)
    return out

def representative_dot(cell):
    """The model a cell stands for: certify/ of a small cell (cell.json), else a converged variant."""
    cj = jload(os.path.join(cell, 'cell.json'))
    if cj and cj.get('representative'):
        p = os.path.join(ROOT, cj['representative'], 'm.dot')
        if os.path.exists(p):
            return p
    for v in ['ttt-s0', 'lsharp-s0'] + sorted(os.listdir(cell)):
        p = os.path.join(cell, v, 'm.dot')
        if os.path.isdir(os.path.join(cell, v)) and os.path.exists(p) and \
                (jload(os.path.join(cell, v, 'm_info.json')) or {}).get('run_outcome', {}).get('final_conformance_completed'):
            return p
    return None

def compositions(root):
    out, R = [], os.path.join(root, 'runs')
    if not os.path.isdir(R):
        return out
    for target in sorted(os.listdir(R)):
        T = os.path.join(R, target)
        cells = {(a, t): representative_dot(os.path.join(T, a, t))
                 for a in sorted(os.listdir(T)) if os.path.isdir(os.path.join(T, a))
                 for t in ('small', 'mid') if os.path.isdir(os.path.join(T, a, t))}
        smalls = {a: load_dot(p) for (a, t), p in cells.items() if t == 'small' and p}
        for (area, tier), mp in sorted(cells.items()):
            if tier != 'mid' or not mp:
                continue
            mid = load_dot(mp)
            m_inputs = {i for st in mid[1] for i in mid[1][st]}
            seen = set()
            for a1, a2 in itertools.combinations(sorted(smalls), 2):
                parts = [smalls[a1], smalls[a2]]
                p_init, p_trans, p_inputs, shared = compose(parts)
                if not set(p_inputs) <= m_inputs:
                    continue
                n_prod = minimal_size(p_init, p_trans, p_inputs)
                n_mid = minimal_size(mid[0], mid[1], p_inputs)
                divs = compose_diff(mid, (p_init, p_trans), p_inputs)
                out.append({'kind': 'composition-size', 'model': os.path.relpath(mp, root), 'parts': [a1, a2],
                            'shared': shared, 'product_states': n_prod, 'mid_restricted_states': n_mid,
                            'divergences': len(divs), 'score': 0})
                for w, i, om, op, pr in divs:
                    key = tuple(a for a, _ in w) + (i,)
                    if key in seen:
                        continue                         # same word from another pair of parts
                    seen.add(key)
                    dp = i.startswith(DATA_PLANE)
                    all_ok = all(o == 'OK' for _, o in w)
                    out.append({'kind': 'composition', 'model': os.path.relpath(mp, root), 'parts': [a1, a2],
                                'input': i, 'mid_out': om, 'product_out': op,
                                'conflict': op.startswith('CONFLICT'),
                                'witness': w + [(i, om)],
                                'score': 3 if dp and all_ok and op == 'OK' else 2 if dp else 1})
    return out

# ------------------------------------------------------------------------------- replay
def adapter_for(model_rel):
    if args.adapter:
        return args.adapter
    if not args.plan:
        return None
    plan = yaml.safe_load(open(args.plan))
    parts = model_rel.split(os.sep)
    if len(parts) > 1 and parts[0] == 'runs' and parts[1] in plan.get('targets', {}):
        gen = os.path.join(ROOT, 'adapters', parts[1])
        if os.path.exists(os.path.join(gen, 'adapter.yaml')):
            return gen
        a = plan['targets'][parts[1]]['adapter']
        return a if os.path.isabs(a) else os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(args.plan)), a))
    return None

def replay(adapter, inputs):
    desc = yaml.safe_load(open(os.path.join(adapter, 'adapter.yaml')))
    code_to = {c: o for o, cs in desc.get('outputs', {}).items() for c in cs}
    req = ['HELLO', 'CAPS', 'RESET'] + [f'STEP {i.replace(" ", "")}' for i in inputs] + ['OBSERVE', 'QUIT']
    try:
        p = subprocess.run(desc['command'], input='\n'.join(req) + '\n', capture_output=True, text=True, timeout=300,
                           cwd=adapter)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {'error': repr(e)}
    lines = p.stdout.splitlines()
    resp = [l for l in lines if l.startswith(('STATUS', 'REFUSED', 'FAIL'))]
    abstract = []
    for l in resp[1:] if resp and resp[0].startswith('STATUS') and len(resp) > len(inputs) else resp:
        m = re.match(r'STATUS\s+(-?\d+)', l)
        abstract.append(code_to.get(int(m.group(1)), desc.get('default', 'ERROR')) if m else l.split()[0])
    obs = [l for l in lines if l.startswith(('FSR', 'OBSERVE', 'READOUT'))]
    return {'raw': resp, 'outputs': abstract[-len(inputs):] if inputs else [], 'observe': obs[-1] if obs else None}

# ------------------------------------------------------------------------------- main
items = []
for dot in sorted(find_models(ROOT)):
    try:
        items += analyse_model(dot)
    except Exception as e:
        items.append({'kind': 'error', 'model': os.path.relpath(dot, ROOT), 'note': repr(e), 'score': 0})
items += collect_outputs(ROOT)
items += compositions(ROOT)

if args.replay:
    for it in items:
        if it['kind'] not in args.replay_kinds.split(',') or not it.get('witness'):
            continue
        a = adapter_for(it['model'])
        if not a:
            it['replay'] = {'error': 'no adapter for this model'}
            continue
        w = [i for i, _ in it['witness']] + ([i for i, _ in it['repair']] if it.get('repair') else [])
        r = replay(a, w)
        exp = [o for _, o in it['witness']] + ([o for _, o in it['repair']] if it.get('repair') else [])
        r['matched'] = r.get('outputs') == exp
        it['replay'] = r
        it['evidence_level'] = 'REPRODUCED' if r['matched'] else 'DIFFERED'

for it in items:
    it['triage'] = ''                      # SUT | harness | monitor | config | duplicate - by hand

items.sort(key=lambda x: (-x.get('score', 0), x['kind'], x.get('model', '')))
os.makedirs(OUTD, exist_ok=True)
json.dump(items, open(os.path.join(OUTD, 'anomalies.json'), 'w'), indent=1, default=list)

kinds = ['accept-unusable', 'composition', 'recovery', 'absorbing', 'stress', 'validate', 'discover', 'finding', 'cross-diff',
         'reset-diff', 'widening', 'stability', 'code-split', 'ok-selfloop', 'composition-size', 'error']
cnt = collections.Counter(x['kind'] for x in items)
L = ['# Anomalies', '', f'Root `{ROOT}`. Candidates, not findings: every row needs a witness replay and a',
     'triage call (SUT / harness / monitor / config) before it goes into a report. '
     'Score 3 = strongest lead.', '', '| kind | count |', '|---|---|']
L += [f'| {k} | {cnt[k]} |' for k in kinds if cnt[k]]
for k in kinds:
    rows = [x for x in items if x['kind'] == k]
    if not rows:
        continue
    L += ['', f'## {k} ({len(rows)})', '']
    for x in rows[:args.top]:
        head = f"- **{x.get('score', '')}** `{x.get('model')}`"
        if 'state' in x and x['state'] is not None:
            head += f" state {x['state']}"
        detail = {kk: v for kk, v in x.items() if kk not in ('kind', 'model', 'state', 'witness', 'repair', 'score',
                                                              'replay', 'triage')}
        L.append(head + (' - ' + ', '.join(f'{kk}={v}' for kk, v in detail.items()) if detail else ''))
        if x.get('witness'):
            L.append(f"  - witness: `{word(x['witness'])}`")
        if x.get('repair'):
            L.append(f"  - shortest repair: `{word(x['repair'])}`")
        if x.get('replay'):
            r = x['replay']
            L.append(f"  - replay: {x.get('evidence_level', '')} {r.get('error', '')} observe=`{r.get('observe')}`")
    if len(rows) > args.top:
        L.append(f'- … {len(rows) - args.top} more in anomalies.json')
open(os.path.join(OUTD, 'ANOMALIES.md'), 'w').write('\n'.join(L) + '\n')
print(f"{len(items)} candidates: " + ', '.join(f'{k} {cnt[k]}' for k in kinds if cnt[k]))
print(os.path.join(OUTD, 'ANOMALIES.md'))
