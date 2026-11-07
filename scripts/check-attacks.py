#!/usr/bin/env python3
"""Validate the attack catalogue (catalogue/attacks.md) and print the per-attack campaign manifest.

Run from the repo root:
  python3 scripts/check-attacks.py [catalogue/attacks] [--carrier auth|clear] [--json FILE] [--write-index]

Checks: every alphabet input has a role under every attacker; every batch and monitor an attack
names exists; a `ready` attack has monitors, each applicable on its batches (a `requires` input in
them) and reading at least one input that is `atk` for its attacker; attack monitors (AM-*) and their attack agree.
--json writes the manifest wp-campaign.py consumes (attacks, roles, monitor catalogue dirs).
--write-index regenerates catalogue/attacks/README.md.
Exit status 1 on any error."""
import sys, os, glob, json, fnmatch, argparse, yaml

ap = argparse.ArgumentParser()
ap.add_argument('dir', nargs='?', default='catalogue/attacks')
ap.add_argument('--carrier', default='auth', choices=['auth', 'clear'])
ap.add_argument('--properties', default='catalogue/properties')
ap.add_argument('--capabilities', default='catalogue/attacker-capabilities.yaml')
ap.add_argument('--json')
ap.add_argument('--write-index', action='store_true')
args = ap.parse_args()

errors, warnings = [], []
def err(m): errors.append(m)
def warn(m): warnings.append(m)

# ---------------------------------------------------------------- roles
cap = yaml.safe_load(open(args.capabilities))
alphabet = yaml.safe_load(open(cap['alphabet']))
attackers = cap['attackers']
inputs = alphabet['inputs']
batches = alphabet['batches']

def role_table(carrier):
    """{input: {'A_link': role, 'A_op': role, 'expect': ..., 'why': ...}} - first matching rule wins,
    then the carrier override (first matching override rule wins, per attacker)."""
    table = {}
    for i in inputs:
        rule = next((r for r in cap['rules'] if any(fnmatch.fnmatchcase(i, g) for g in r['match'])), None)
        if rule is None:
            err(f"input {i!r} matches no rule in {args.capabilities}")
            continue
        table[i] = {a: rule[a] for a in attackers}
        table[i].update(expect=rule['expect'], why=rule['why'])
        for o in cap.get('overrides', {}).get(carrier, []):
            if any(fnmatch.fnmatchcase(i, g) for g in o['match']):
                table[i].update({a: o[a] for a in attackers if a in o})
                break
        for a in attackers:
            if table[i][a] not in ('atk', 'env', 'n/a'):
                err(f"input {i!r}: role {table[i][a]!r} for {a} is not atk|env|n/a")
    return table

roles = role_table(args.carrier)

# ---------------------------------------------------------------- monitors
MON_DIRS = [args.properties, os.path.join(args.dir, 'monitors')]
monitors = {}
for d in MON_DIRS:
    for f in sorted(glob.glob(os.path.join(d, '*.yaml'))):
        p = yaml.safe_load(open(f))
        for vn, v in (p.get('variants') or {'-': p}).items():
            name = p['id'] + ('' if vn == '-' else '.' + vn)
            dfa = v['dfa']
            monitors[name] = dict(property=p['id'], cls=p['class'], spec_ref=p.get('spec_ref', []),
                                  batches=p.get('batches', []), attack=p.get('attack'),
                                  requires=dfa['alphabet'].get('requires', dfa['alphabet']['inputs']),
                                  inputs=dfa['alphabet']['inputs'],
                                  source=os.path.relpath(f))
            for i in dfa['alphabet']['inputs']:
                if i not in roles and i not in inputs:
                    warn(f"monitor {name}: input {i!r} is not in {cap['alphabet']}")

# ---------------------------------------------------------------- attacks
STATUSES = {'ready', 'needs_monitor', 'needs_symbol', 'final_model_check'}
GOALS = {'G-int', 'G-fresh', 'G-key', 'G-avail', 'G-oracle'}
attacks = []
for f in sorted(glob.glob(os.path.join(args.dir, '*.yaml'))):
    a = yaml.safe_load(open(f))
    aid = a.get('id', f)
    if os.path.basename(f) != aid + '.yaml': err(f"{f}: id {aid!r} does not match the file name")
    if a.get('attacker') not in attackers: err(f"{aid}: attacker {a.get('attacker')!r} not in {attackers}")
    if a.get('goal') not in GOALS: err(f"{aid}: goal {a.get('goal')!r} not in {sorted(GOALS)}")
    if a.get('kind') not in ('single', 'chain'): err(f"{aid}: kind must be single|chain")
    if a.get('status') not in STATUSES: err(f"{aid}: status {a.get('status')!r} not in {sorted(STATUSES)}")
    if a.get('kind') == 'chain' and not a.get('steps'): err(f"{aid}: a chain lists its steps")
    for b in a.get('batches', []):
        if b not in batches: err(f"{aid}: batch {b!r} not in {cap['alphabet']}")
    batch_inputs = sorted({i for b in a.get('batches', []) if b in batches for i in batches[b]})
    a['_inputs'] = batch_inputs
    for m in a.get('monitors', []):
        if m not in monitors: err(f"{aid}: monitor {m!r} not found in {MON_DIRS}")
        elif monitors[m]['attack'] and monitors[m]['attack'] != aid:
            err(f"{aid}: monitor {m} declares attack {monitors[m]['attack']}")
    if a.get('status') == 'ready':
        if not a.get('monitors'): err(f"{aid}: ready but no monitors")
        if a.get('carrier', 'auth') != args.carrier and a.get('carrier') != 'any':
            warn(f"{aid}: written for carrier={a.get('carrier')}, checked with carrier={args.carrier}")
        for m in [m for m in a.get('monitors', []) if m in monitors]:
            req = [i for i in monitors[m]['requires'] if i in batch_inputs]
            if not req:
                err(f"{aid}: monitor {m} is NOT_APPLICABLE on the attack's batches (requires {monitors[m]['requires']})")
                continue
            # the monitor must read at least one input the attacker controls (chains: the replay step)
            read = [i for i in monitors[m]['inputs'] if i in batch_inputs]
            atk = [i for i in read if roles.get(i, {}).get(a['attacker']) == 'atk']
            if not atk:
                err(f"{aid}: monitor {m} reads {read} within the batches, none is `atk` for {a['attacker']}")
    attacks.append(a)

for name, m in monitors.items():
    if m['attack'] and not any(name in a.get('monitors', []) for a in attacks):
        err(f"monitor {name} declares attack {m['attack']} but no attack lists it")

def classify(witness_inputs, attacker, table=roles):
    """Definition clause 1 of attacks.md: every input atk|env, at least one atk."""
    out = [i for i in witness_inputs if table.get(i, {}).get(attacker) not in ('atk', 'env')]
    if out: return 'out_of_model', out
    if not any(table[i][attacker] == 'atk' for i in witness_inputs): return 'no_attacker_input', []
    return 'attack', []

# ---------------------------------------------------------------- output
print(f"{len(attacks)} attacks, {len(monitors)} monitors, {len(inputs)} inputs, carrier={args.carrier}\n")
print(f"{'id':8} {'attacker':7} {'goal':8} {'kind':6} {'status':17} {'batches':14} {'|I|':>3}  monitors")
for a in attacks:
    print(f"{a['id']:8} {a['attacker']:7} {a['goal']:8} {a['kind']:6} {a['status']:17} "
          f"{','.join(a['batches']):14} {len(a['_inputs']):3}  {', '.join(a['monitors']) or 'none'}")
for w in warnings: print('warning:', w)
for e in errors: print('ERROR:', e)

if args.json and not errors:
    with open(args.json, 'w') as f:
        json.dump({'carrier': args.carrier, 'alphabet': cap['alphabet'], 'monitor_dirs': MON_DIRS,
                   'roles': roles,
                   'monitors': {n: {k: v for k, v in m.items()} for n, m in monitors.items()},
                   'attacks': [{k: v for k, v in a.items() if not k.startswith('_')} | {'inputs': a['_inputs']}
                               for a in attacks]}, f, indent=1)
    print(f"\nmanifest -> {args.json}")

if args.write_index and not errors:
    rows = ['# Attack catalogue - index', '',
            'Generated by `scripts/check-attacks.py --write-index`; definitions in `../attacks.md`, roles in',
            '`../attacker-capabilities.yaml`, chain monitors in `monitors/` (property-file format).', '',
            '| id | attacker | goal | kind | status | batches | monitors | source | title |',
            '|---|---|---|---|---|---|---|---|---|']
    for a in attacks:
        rows.append(f"| `{a['id']}` | {a['attacker']} | {a['goal']} | {a['kind']} | {a['status']} | "
                    f"{', '.join(a['batches'])} | {', '.join('`'+m+'`' for m in a['monitors']) or 'none'} | "
                    f"{', '.join(a['source'])} | {a['title']} |")
    with open(os.path.join(args.dir, 'README.md'), 'w') as f:
        f.write('\n'.join(rows) + '\n')
    print(f"index -> {os.path.join(args.dir, 'README.md')}")

sys.exit(1 if errors else 0)
