#!/usr/bin/env python3
"""Per-attack stabilise-then-certify campaign (catalogue/attacks.md, Verdicts).

Run from the repo root:
  python3 scripts/wp-campaign.py --adapter <adapter dir> --out <campaign dir> [--attacks ATK-L01,ATK-C01]
                                 [--k 2] [--bound0 1000] [--rounds 6] [--max-wp-tests 2e6]
                                 [--timeout 7200] [--jobs 1] [--carrier auth|clear] [--dry-run]

Attacks with the same batch set share one learning series (the model does not depend on the
attack). Per series:
  stabilise  random-wp rounds, bound doubling from --bound0, until the hypothesis size n is the
             same in two consecutive rounds (VeCIA §VII-A);
  certify    `random-wp+wpmethod` with max_states N = n + k, unless the estimated Wp suite exceeds
             --max-wp-tests (then NOT_CERTIFIED);
then every attack of the series gets a verdict from the last run: VIOLATED (a confirmed witness
inside the attacker model), ABSENT<=N (certified, every applicable monitor holds), NOT_OBSERVED,
NOT_CERTIFIED, NOT_APPLICABLE, or REPORTING_ONLY / OUT_OF_MODEL (a property violation that is not
an attack under the definition).

Outputs go under --out only, which must lie outside this repository: campaign results are data
(Data/campaigns/... for public SUTs, Data/private/... for private ones), and nothing here writes
the adapter's name into a tracked file."""
import argparse, concurrent.futures, copy, datetime, hashlib, json, os, shutil, subprocess, sys, yaml

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--adapter', required=True)
ap.add_argument('--out', required=True)
ap.add_argument('--attacks', help='comma-separated ids (default: every `ready` attack)')
ap.add_argument('--carrier', default='auth', choices=['auth', 'clear'])
ap.add_argument('--config', default=os.path.join(REPO, 'config/run.yaml'))
ap.add_argument('--jar', default=os.path.join(REPO, 'core/target/autosdls.jar'))
ap.add_argument('--k', type=int, default=2, help='Wp lookahead beyond the stabilised size: N = n + k')
ap.add_argument('--bound0', type=int, default=1000, help='random-wp tests in the first stabilise round')
ap.add_argument('--rounds', type=int, default=6, help='maximum stabilise rounds')
ap.add_argument('--max-wp-tests', type=float, default=2e6, help='abort certify above this estimated Wp suite size')
ap.add_argument('--timeout', type=int, default=7200, help='seconds per learning run')
ap.add_argument('--jobs', type=int, default=1, help='series learned in parallel')
ap.add_argument('--seed', type=int, default=0)
ap.add_argument('--dry-run', action='store_true')
args = ap.parse_args()

OUT = os.path.abspath(args.out)
if os.path.commonpath([OUT, REPO]) == REPO:
    sys.exit(f"--out {OUT} is inside the repository; campaign results belong under Data/")
os.makedirs(OUT, exist_ok=True)

# ---------------------------------------------------------------- manifest and monitor catalogue
manifest_path = os.path.join(OUT, 'attacks-manifest.json')
r = subprocess.run([sys.executable, os.path.join(REPO, 'scripts/check-attacks.py'),
                    os.path.join(REPO, 'catalogue/attacks'), '--carrier', args.carrier,
                    '--properties', os.path.join(REPO, 'catalogue/properties'),
                    '--capabilities', os.path.join(REPO, 'catalogue/attacker-capabilities.yaml'),
                    '--json', manifest_path], cwd=REPO, capture_output=True, text=True)
if r.returncode != 0:
    sys.exit("check-attacks.py failed:\n" + r.stdout + r.stderr)
manifest = json.load(open(manifest_path))
roles = manifest['roles']

# one catalogue directory for the learner: the properties plus the attack monitors (copied, so the
# campaign records exactly what it checked)
MON = os.path.join(OUT, 'monitors')
if not args.dry_run:
    shutil.rmtree(MON, ignore_errors=True)
    os.makedirs(MON)
    for d in manifest['monitor_dirs']:
        src = os.path.join(REPO, d)
        for f in sorted(os.listdir(src)):
            if f.endswith('.yaml'):
                shutil.copy(os.path.join(src, f), MON)

wanted = set(args.attacks.split(',')) if args.attacks else None
attacks = [a for a in manifest['attacks']
           if (wanted is None and a['status'] == 'ready') or (wanted and a['id'] in wanted)]
if wanted and wanted - {a['id'] for a in attacks}:
    sys.exit(f"unknown attack ids: {sorted(wanted - {a['id'] for a in attacks})}")
series = {}
for a in attacks:
    series.setdefault('+'.join(sorted(a['batches'])), []).append(a)

base_cfg = yaml.safe_load(open(args.config))

def config_for(batches, oracle, bound, max_states):
    c = copy.deepcopy(base_cfg)
    c['alphabet'] = os.path.join(REPO, manifest['alphabet'])
    c['batches'] = batches
    c['seed'] = args.seed
    c.setdefault('equivalence', {}).update(oracle=oracle, bound=int(bound), max_states=int(max_states))
    c['schedule'] = 'per_hypothesis'
    c.setdefault('check', {}).update(properties=MON, confirm=True, stop_on_first=False)
    return c

def learn(sdir, name, batches, oracle, bound, max_states, log):
    """One learning run; returns its info JSON (or a stub with `failed`)."""
    rdir = os.path.join(sdir, name)
    cfg_path = os.path.join(sdir, name + '.yaml')
    cmd = ['java', '-jar', args.jar, 'learn', '-c', cfg_path, '--adapter', os.path.abspath(args.adapter),
           '-o', rdir, '--name', 'm']
    log.append({'run': name, 'oracle': oracle, 'bound': bound, 'max_states': max_states, 'cmd': cmd})
    if args.dry_run:
        print('  [dry-run]', name, oracle, f'bound={bound}', f'max_states={max_states}')
        return {'automaton_size': None, 'dry_run': True}
    with open(cfg_path, 'w') as f:
        yaml.safe_dump(config_for(batches, oracle, bound, max_states), f, sort_keys=False)
    os.makedirs(rdir, exist_ok=True)
    try:
        with open(os.path.join(sdir, name + '.log'), 'w') as lf:
            p = subprocess.run(cmd, cwd=REPO, stdout=lf, stderr=subprocess.STDOUT, timeout=args.timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = 'timeout'
    info_path = os.path.join(rdir, 'm_info.json')
    info = json.load(open(info_path)) if os.path.exists(info_path) else {}
    info['_rc'] = rc
    info['_dir'] = rdir
    fpath = os.path.join(rdir, 'm_findings.json')
    info['_findings'] = json.load(open(fpath)) if os.path.exists(fpath) else []
    return info

def wp_estimate(n, inputs, k):
    """Upper estimate of the Wp suite at depth k on an n-state hypothesis: access words x middle
    words of length <= k+1 x a characterising set of at most n words."""
    return n * sum(inputs ** i for i in range(k + 2)) * max(n, 1)

def classify(witness, attacker):
    out = [i for i in witness if roles.get(i, {}).get(attacker) not in ('atk', 'env')]
    if out: return 'out_of_model'
    if not any(roles[i][attacker] == 'atk' for i in witness): return 'no_attacker_input'
    return 'attack'

def verdict(a, info, certified, N):
    pv = info.get('property_verdicts', {})
    by_mon = {m: next((v for v, ms in pv.items() if m in ms), 'UNKNOWN') for m in a['monitors']}
    found = [f for f in info.get('_findings', []) if f.get('monitor') in a['monitors'] and f.get('confirmedOnSut')]
    witnesses = []
    for f in found:
        cls = classify(f['inputs'], a['attacker'])
        witnesses.append({'monitor': f['monitor'], 'edge': f.get('edge'), 'class': cls,
                          'trace': ' · '.join(f'{i}/{o}' for i, o in zip(f['inputs'], f['outputs']))})
    effect = [w for w in witnesses if w['class'] == 'attack' and not w['monitor'].endswith('.r')]
    if effect:
        v = 'VIOLATED'
    elif any(w['class'] == 'attack' for w in witnesses):
        v = 'REPORTING_ONLY' if any(m.endswith('.e') for m in a['monitors']) else 'VIOLATED'
    elif witnesses:
        v = 'OUT_OF_MODEL'
    elif all(s == 'NOT_APPLICABLE' for s in by_mon.values()):
        v = 'NOT_APPLICABLE'
    elif any(s in ('INCONCLUSIVE', 'UNKNOWN') for s in by_mon.values()):
        v = 'INCONCLUSIVE'
    elif certified:
        v = f'ABSENT<={N}'
    else:
        v = 'NOT_OBSERVED'
    return {'attack': a['id'], 'attacker': a['attacker'], 'goal': a['goal'], 'verdict': v,
            'monitors': by_mon, 'witnesses': witnesses}

def run_series(key, group):
    sdir = os.path.join(OUT, 'series', key)
    os.makedirs(sdir, exist_ok=True)
    batches = sorted(group[0]['batches'])
    n_inputs = len(group[0]['inputs'])
    log, sizes, last = [], [], None
    print(f"[{key}] {len(group)} attack(s), {n_inputs} inputs: {', '.join(a['id'] for a in group)}")
    stable = None
    for rnd in range(args.rounds):
        bound = args.bound0 * 2 ** rnd
        info = learn(sdir, f'stab-{rnd}', batches, 'random-wp', bound, base_cfg['equivalence']['max_states'], log)
        if args.dry_run:
            if rnd == 1: break
            continue
        last = info
        sizes.append(info.get('automaton_size'))
        print(f"[{key}] stabilise round {rnd}: bound {bound}, {sizes[-1]} states, rc {info['_rc']}")
        if info['_rc'] != 0 or sizes[-1] is None:
            break
        if rnd >= 1 and sizes[-1] == sizes[-2]:
            stable = sizes[-1]
            break
    out = {'series': key, 'batches': batches, 'inputs': n_inputs, 'stabilise_sizes': sizes, 'runs': log}
    certified, N = False, None
    if args.dry_run:
        learn(sdir, 'certify', batches, 'random-wp+wpmethod', args.bound0, 0, log)
    elif stable is None:
        out['certify'] = 'NOT_CERTIFIED: size not stable' if (last or {}).get('_rc') == 0 else 'NOT_CERTIFIED: run failed'
    else:
        N = stable + args.k
        est = wp_estimate(stable, n_inputs, args.k)
        out['wp_estimate'] = est
        if est > args.max_wp_tests:
            out['certify'] = f'NOT_CERTIFIED: estimated Wp suite {est:.3g} > {args.max_wp_tests:.3g}'
        else:
            info = learn(sdir, 'certify', batches, 'random-wp+wpmethod', args.bound0 * 2 ** (len(sizes) - 1), N, log)
            n_c = info.get('automaton_size')
            completed = info.get('run_outcome', {}).get('final_conformance_completed') is True and info['_rc'] == 0
            if info['_rc'] == 0:
                last = info
            if not completed:
                out['certify'] = f"NOT_CERTIFIED: certify run rc={info['_rc']}, conformance not completed"
            elif n_c is not None and n_c > N:
                out['certify'] = f'NOT_CERTIFIED: certified model has {n_c} states > N={N}; rerun with a larger --k'
            else:
                certified = True
                out['certify'] = f'CERTIFIED: Wp(N={N}), model {n_c} states'
            print(f"[{key}] certify: {out['certify']}")
    if last is not None:
        out['model'] = os.path.relpath(os.path.join(last['_dir'], 'm.dot'), OUT)
        out['symbols'] = last.get('symbols_total')
        out['verdicts'] = [verdict(a, last, certified, N) for a in group]
    return out

started = datetime.datetime.now().astimezone().isoformat(timespec='seconds')
with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
    results = list(ex.map(lambda kv: run_series(*kv), sorted(series.items())))

if args.dry_run:
    sys.exit(0)

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()[:16]

git = lambda *a: subprocess.run(['git', *a], cwd=REPO, capture_output=True, text=True).stdout.strip()
campaign = {'started': started, 'finished': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
            'autosdls_revision': git('rev-parse', 'HEAD'), 'autosdls_dirty': bool(git('status', '--porcelain')),
            'jar_sha256': sha(args.jar), 'adapter': os.path.abspath(args.adapter), 'carrier': args.carrier,
            'k': args.k, 'bound0': args.bound0, 'rounds': args.rounds, 'max_wp_tests': args.max_wp_tests,
            'seed': args.seed, 'series': results}
with open(os.path.join(OUT, 'campaign.json'), 'w') as f:
    json.dump(campaign, f, indent=1)

lines = [f"# Attack campaign — {started}", '',
         f"Adapter `{os.path.basename(os.path.abspath(args.adapter))}`, carrier {args.carrier}, k={args.k}. "
         f"AutoSDLS `{campaign['autosdls_revision'][:10]}`{' (dirty)' if campaign['autosdls_dirty'] else ''}. "
         "Verdict semantics: `catalogue/attacks.md`.", '',
         '| series | stabilise sizes | certify | attack | attacker | goal | verdict | witness |',
         '|---|---|---|---|---|---|---|---|']
for s in results:
    for v in s.get('verdicts', []) or [{'attack': '—', 'attacker': '', 'goal': '', 'verdict': '', 'witnesses': []}]:
        w = next((x for x in v['witnesses'] if x['class'] == 'attack'), v['witnesses'][0] if v['witnesses'] else None)
        lines.append(f"| {s['series']} | {s['stabilise_sizes']} | {s.get('certify', '')} | `{v['attack']}` | "
                     f"{v['attacker']} | {v['goal']} | **{v['verdict']}** | "
                     f"{('`' + w['trace'] + '` (' + w['monitor'] + ')') if w else ''} |")
with open(os.path.join(OUT, 'SUMMARY.md'), 'w') as f:
    f.write('\n'.join(lines) + '\n')
print('\n'.join(lines))
