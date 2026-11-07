#!/usr/bin/env python3
"""Focus-area server campaign: every AutoSDLS capability over a plan of targets x areas x tiers.

Run from anywhere:
  python3 scripts/server-campaign.py --plan <plan.yaml> [--out <dir>] [--phases preflight,learn,...]
                                     [--only target:area:tier,...] [--jobs 5] [--mem-budget 22g]
                                     [--retry-failed] [--dry-run]

The plan (YAML; relative paths resolve against the plan's directory) declares targets (adapter
dirs + harness env), areas (named batch unions per tier), tier settings (heap, timeout, oracle,
seeds, learners) and the extras (attacks, question scenarios). Phases, in order:

  preflight  adapter-check + reset-check per target; PROVENANCE.md
  learn      small: random-wp stabilise -> random-wp+wpmethod certify at N = n + k
             mid:   random-wp per learner x seed, plus one wmethod control
             reset: the reset-control learn (other AUTOSDLS_RESET) next to its reinit twin
             then, per final model: check, ltsmin (labels), monitor (trace), stress --k auto,
             stress with a continuation, validate, report
  extras     wp-campaign.py (attacks) and question_scenarios.py per target
  discover   per target/area/tier: replay + mutate every model of that cell and its traces
  diff       intra-target stability (compare), tier widening (diff), cross-target double switch
             (diff both directions, fine and coarse), all without the SUT
  analyse    scripts/analyse-campaign.py over the whole tree (ANOMALIES.md)
  big        the big tier, solo, last (it may never finish; its hypotheses/ are kept)

Every step writes <step>.rc next to its output; a rerun skips steps that have one (--retry-failed
redoes failures; command-specific verdict exits are retained). Jobs are admitted under a memory budget (heap + 1G for the harness), so
the same plan runs on a laptop and on the server. Outputs go under --out only, outside this
repository; the script writes no target name into a tracked file."""
import argparse, copy, datetime, hashlib, itertools, json, os, re, shutil, subprocess, sys, threading, time, yaml
from concurrent.futures import ThreadPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PHASES = ['preflight', 'learn', 'extras', 'discover', 'diff', 'analyse', 'big']

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument('--plan', required=True)
ap.add_argument('--out', help='campaign directory (default: plan `out:`)')
ap.add_argument('--phases', default=','.join(PHASES))
ap.add_argument('--only', help='comma-separated target:area:tier filters, `*` allowed (e.g. cryptolib:*:small)')
ap.add_argument('--jobs', type=int, help='max parallel jobs (default: plan `jobs:` or 4)')
ap.add_argument('--mem-budget', help='memory for jobs, e.g. 22g (default: MemAvailable - 2G)')
ap.add_argument('--retry-failed', action='store_true', help='redo failed steps, retaining command-specific verdict exits')
ap.add_argument('--dry-run', action='store_true', help='print the jobs, run nothing')
args = ap.parse_args()

PLAN_PATH = os.path.abspath(args.plan)
PLAN_DIR = os.path.dirname(PLAN_PATH)
plan = yaml.safe_load(open(PLAN_PATH))
rel = lambda p: p if os.path.isabs(p) else os.path.normpath(os.path.join(PLAN_DIR, p))
OUT = os.path.abspath(args.out or rel(plan['out']))
if os.path.commonpath([OUT, REPO]) == REPO:
    sys.exit(f"--out {OUT} is inside the repository; campaign results belong under Data/")
JAR = rel(plan.get('jar', os.path.join(REPO, 'core/target/autosdls.jar')))
BASE_CFG_PATH = rel(plan.get('config', os.path.join(REPO, 'config/run.yaml')))
phases = [p for p in args.phases.split(',') if p]
for p in phases:
    if p not in PHASES:
        sys.exit(f"unknown phase {p}; one of {PHASES}")
if not args.dry_run and not os.path.exists(JAR):
    sys.exit(f"no {JAR}: run `make build` in {REPO}")

def parse_mem(s):
    m = re.fullmatch(r'(\d+(?:\.\d+)?)([gGmM]?)', str(s))
    if not m:
        sys.exit(f"bad memory size {s}")
    return float(m.group(1)) * (1 if m.group(2).lower() in ('g', '') else 1 / 1024)

def mem_available_g():
    try:
        for line in open('/proc/meminfo'):
            if line.startswith('MemAvailable:'):
                return int(line.split()[1]) / 1024 / 1024
    except OSError:
        pass
    return 8.0

JOBS = args.jobs or plan.get('jobs', 4)
BUDGET = parse_mem(args.mem_budget or plan.get('mem_budget') or f"{max(2.0, mem_available_g() - 2):.1f}g")

# ------------------------------------------------------------------------------- filters / tiers
def selected(target, area, tier):
    if not args.only:
        return True
    for f in args.only.split(','):
        parts = (f.split(':') + ['*', '*', '*'])[:3]
        if all(p in ('*', v) for p, v in zip(parts, (target, area, tier))):
            return True
    return False

def target_selected(name, area='*'):
    """For per-target work outside the area grid (preflight, extras): the filter's target matches
    and its area is `*` or the given pseudo-area."""
    if not args.only:
        return True
    for f in args.only.split(','):
        parts = (f.split(':') + ['*', '*'])[:2]
        if parts[0] in ('*', name) and parts[1] in ('*', area):
            return True
    return False

TIER_DEFAULTS = {
    'small': {'heap': '2g', 'timeout': 7200, 'bound0': 1000, 'rounds': 5, 'k': 2, 'max_wp_tests': 2e6,
              'max_states': 6},
    'mid': {'heap': '4g', 'timeout': 21600, 'oracle': 'random-wp', 'bound': 20000, 'seeds': [0, 1, 2],
            'learners': ['ttt', 'lsharp'], 'control': 'wmethod', 'max_states': 8},
    'big': {'heap': '20g', 'timeout': 86400, 'oracle': 'random-wp', 'bound': 20000, 'seeds': [0],
            'learners': ['ttt'], 'max_states': 8},
}
tiers = {t: dict(TIER_DEFAULTS[t], **(plan.get('tiers', {}).get(t) or {})) for t in TIER_DEFAULTS}
post_cfg = dict({'schedule': 'per_query', 'repetitions': 8, 'stress_k': 'auto', 'continuation_k': 64,
                 'validate': True, 'validate_symbols': 300000, 'ltsmin': True}, **(plan.get('post') or {}))

# ------------------------------------------------------------------------------- bookkeeping
LOCK = threading.Lock()
STATUS = os.path.join(OUT, 'status.tsv')

def status(*cols):
    line = '\t'.join([datetime.datetime.now().isoformat(timespec='seconds'), *map(str, cols)])
    with LOCK:
        print(line, flush=True)
        if not args.dry_run:
            with open(STATUS, 'a') as f:
                f.write(line + '\n')

class MemPool:
    """Admit a job when both a job slot and its memory are free."""
    def __init__(self, budget, jobs):
        self.free, self.slots, self.cv = budget, jobs, threading.Condition()
    def acquire(self, need):
        need = min(need, BUDGET)        # a job bigger than the budget runs alone
        with self.cv:
            self.cv.wait_for(lambda: self.slots > 0 and self.free >= need)
            self.free -= need; self.slots -= 1
        return need
    def release(self, need):
        with self.cv:
            self.free += need; self.slots += 1; self.cv.notify_all()

POOL = MemPool(BUDGET, JOBS)

def step(dirpath, name, cmd, timeout, env=None, log_name=None, verdict_codes=()):
    """Run one command once: <dir>/<name>.rc records its exit code; existing rc = skip."""
    rc_path = os.path.join(dirpath, name + '.rc')
    if os.path.exists(rc_path):
        rc = open(rc_path).read().strip()
        if rc == '0' or rc in verdict_codes or not args.retry_failed:
            return rc
    if args.dry_run:
        print('  [dry-run]', name, ' '.join(map(str, cmd)))
        return 'dry'
    os.makedirs(dirpath, exist_ok=True)
    e = dict(os.environ, **(env or {}))
    t0 = time.time()
    try:
        with open(os.path.join(dirpath, (log_name or name) + '.log'), 'w') as lf:
            rc = str(subprocess.run(cmd, cwd=REPO, stdout=lf, stderr=subprocess.STDOUT, env=e,
                                    timeout=timeout).returncode)
    except subprocess.TimeoutExpired:
        rc = 'timeout'
    open(rc_path, 'w').write(rc + '\n')
    status(os.path.relpath(dirpath, OUT), name, rc, f'{time.time() - t0:.0f}s')
    return rc

def java(heap, *a):
    return ['java', f'-Xmx{heap}', '-jar', JAR, *map(str, a)]

# ------------------------------------------------------------------------------- targets
base_cfg = yaml.safe_load(open(BASE_CFG_PATH))
for key in ('alphabet',):
    if key in base_cfg and not os.path.isabs(base_cfg[key]):
        base_cfg[key] = os.path.join(REPO, base_cfg[key])
base_cfg.setdefault('check', {})
props = base_cfg['check'].get('properties', 'catalogue/properties')
base_cfg['check']['properties'] = props if os.path.isabs(props) else os.path.join(REPO, props)
if plan.get('alphabet'):
    base_cfg['alphabet'] = rel(plan['alphabet'])

def write_adapter(src, desc, env, adir):
    """Keep each run's Docker assignments and local-process environment in agreement."""
    cmd = list(desc['command'])
    if cmd[:2] == ['docker', 'run']:
        img = cmd.pop()
        for k, v in env.items():
            cmd += ['-e', f'{k}={v}']
        cmd.append(img)
    if not args.dry_run:
        os.makedirs(adir, exist_ok=True)
        for f in os.listdir(src):
            p = os.path.join(src, f)
            if os.path.isfile(p) and f != 'adapter.yaml':
                shutil.copy(p, adir)
        with open(os.path.join(adir, 'adapter.yaml'), 'w') as f:
            f.write(f"# generated by server-campaign.py from {src}/adapter.yaml\n")
            yaml.safe_dump(dict(desc, command=cmd), f, sort_keys=False)
    return adir


def with_env(t, overrides, adir):
    if not overrides:
        return t
    env = dict(t['env'], **{k: str(v) for k, v in overrides.items()})
    adapter = write_adapter(t['src'], t['desc'], env, adir)
    return dict(t, env=env, adapter=adapter)


targets = {}
for tname, t in plan['targets'].items():
    src = rel(t['adapter'])
    desc = yaml.safe_load(open(os.path.join(src, 'adapter.yaml')))
    env = {k: str(v) for k, v in (t.get('env') or {}).items()}
    if t.get('image') and desc['command'][:2] == ['docker', 'run']:
        desc['command'][-1] = t['image']
    adir = src
    if env or t.get('image'):
        adir = write_adapter(src, desc, env, os.path.join(OUT, 'adapters', tname))
    targets[tname] = {'name': tname, 'adapter': adir, 'src': src, 'env': env, 'desc': desc,
                      'continuation': t.get('continuation'), 'reset_history': t.get('reset_history', []),
                      'reset_continuation': t.get('reset_continuation'), 'questions': t.get('questions'),
                      'attacks': t.get('attacks', True), 'reset_control': t.get('reset_control'),
                      'tiers': t.get('tiers', ['small', 'mid', 'big']), 'areas': t.get('areas'), 'root': OUT,
                      'image': next((c for c in reversed(desc['command']) if 'adapter' in c), '')}

areas = plan['areas']

# peers: targets learned by another campaign (another machine), used only by the cross-target diff.
# `peers: {name: path to that campaign's out dir}`; their models are read, never re-run.
peers = {name: {'name': name, 'root': rel(path), 'peer': True} for name, path in (plan.get('peers') or {}).items()}

def alive(t):
    """False once this target's preflight adapter-check has failed (e.g. no image yet): its
    learning, extras and discovery are skipped instead of failing unit by unit."""
    rc = os.path.join(OUT, 'preflight', t['name'], 'adapter-check.rc')
    ok = not os.path.exists(rc) or open(rc).read().strip() == '0'
    if not ok and t['name'] not in _skipped:
        _skipped.add(t['name'])
        status(t['name'], 'SKIPPED', 'preflight adapter-check failed', '')
    return ok
_skipped = set()

def has_area(t, area):
    return t.get('areas') is None or area in t['areas']

def run_cfg(batches, learner, seed, oracle, bound, max_states, schedule=None, extra=None):
    c = copy.deepcopy(base_cfg)
    c['batches'] = list(batches)
    c['learner'] = learner
    c['seed'] = seed
    c['schedule'] = schedule or post_cfg['schedule']
    c.setdefault('equivalence', {}).update(oracle=oracle, bound=int(bound), max_states=int(max_states),
                                           repetitions=int(post_cfg['repetitions']))
    c['check'].update(confirm=True, stop_on_first=False)
    vb = c.setdefault('validation', {}).setdefault('budget', {})
    vb['total_symbols'] = int(post_cfg['validate_symbols'])
    vb['preflight_symbols'] = min(int(vb.get('preflight_symbols', 10000)), vb['total_symbols'] // 10)
    for k, v in (extra or {}).items():
        c[k] = v
    return c

def info_of(rdir):
    p = os.path.join(rdir, 'm_info.json')
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None

def learn(t, rdir, cfg, heap, timeout, env=None):
    t = with_env(t, env, rdir + '.adapter')
    cfg_path = rdir + '.yaml'
    if not args.dry_run:
        os.makedirs(os.path.dirname(rdir), exist_ok=True)
        if not os.path.exists(rdir + '.rc') or args.retry_failed:
            with open(cfg_path, 'w') as f:
                yaml.safe_dump(cfg, f, sort_keys=False)
    rc = step(os.path.dirname(rdir), os.path.basename(rdir),
              java(heap, 'learn', '-c', cfg_path, '--adapter', t['adapter'], '-o', rdir, '--name', 'm'),
              timeout, env=t['env'])
    return rc, info_of(rdir)

def post(t, rdir, heap, timeout):
    """Every model-level capability on one learned model. Each step is independent: one failing
    does not stop the others."""
    model = os.path.join(rdir, 'm.dot')
    if not args.dry_run and not os.path.exists(model):
        return
    cfg = rdir + '.yaml'
    a, P = t['adapter'], os.path.join(rdir, 'post')
    env = t['env']
    step(P, 'check', java(heap, 'check', model, '--adapter', a, '-c', cfg, '--json', os.path.join(P, 'check.json')),
         timeout, env, verdict_codes=('1',))
    trace = os.path.join(rdir, 'm_trace.log')
    step(P, 'monitor', java(heap, 'monitor', trace, '--adapter', a, '--json', os.path.join(P, 'monitor.json')),
         timeout, env, verdict_codes=('1',))
    labels = os.path.join(rdir, 'm_labels.json')
    if post_cfg['ltsmin'] and t['desc'].get('readout'):
        step(P, 'ltsmin', java(heap, 'ltsmin', model, '--adapter', a, '-c', cfg, '--save-labels', labels,
                               '--json', os.path.join(P, 'ltsmin.json')), timeout, env, verdict_codes=('1',))
    have_labels = args.dry_run or os.path.exists(labels)
    sa = ['--labels', labels] if have_labels else []
    k = post_cfg['stress_k'] if t['desc'].get('invariants') or post_cfg['stress_k'] != 'auto' else 64
    step(P, 'stress-auto', java(heap, 'stress', model, '--adapter', a, '--k', k, *sa,
                                '--json', os.path.join(rdir, 'm_stress.json')), timeout, env, verdict_codes=('1',))
    cont = continuation_for(t, rdir)
    if cont:
        step(P, 'stress-cont', java(heap, 'stress', model, '--adapter', a, '--k', post_cfg['continuation_k'],
                                    '--continuation', cont, '--json', os.path.join(P, 'stress-cont.json')),
             timeout, env, verdict_codes=('1',))
    if post_cfg['validate']:
        step(P, 'validate', java(heap, 'validate', model, '--adapter', a, '-c', cfg, '-o', os.path.join(P, 'validation')),
             timeout, env, verdict_codes=('1', '3'))
    step(P, 'report', java(heap, 'report', rdir, '-c', cfg), 600, env)

def model_inputs(rdir):
    i = info_of(rdir)
    return set(i.get('inputs', [])) if i else set()

def continuation_for(t, rdir):
    """The loss-of-service probe after k repetitions: the target's declared continuation if all its
    symbols are in this model, else PROC_VALID when the data plane is in the alphabet."""
    ins = model_inputs(rdir)
    if args.dry_run:
        return t['continuation'] or 'PROC_VALID'
    if t['continuation'] and all(s.replace(' ', '') in {x.replace(' ', '') for x in ins}
                                 for s in t['continuation'].split(';')):
        return t['continuation']
    return 'PROC_VALID' if 'PROC_VALID' in ins else None

# ------------------------------------------------------------------------------- phase: preflight
def preflight():
    for t in targets.values():
        if not target_selected(t['name']):
            continue
        P = os.path.join(OUT, 'preflight', t['name'])
        step(P, 'adapter-check', java('1g', 'adapter-check', t['adapter']), 1800, t['env'])
        rc_args = []
        for h in t['reset_history']:
            rc_args += ['--history', h]
        if t['reset_continuation']:
            rc_args += ['--continuation', t['reset_continuation']]
        step(P, 'reset-check', java('1g', 'reset-check', t['adapter'], *rc_args), 1800, t['env'])
    if args.dry_run:
        return
    prov = os.path.join(OUT, 'PROVENANCE.md')
    if os.path.exists(prov):
        os.rename(prov, os.path.join(OUT, f'PROVENANCE.{int(time.time())}.md'))
    git = lambda *a: subprocess.run(['git', '-C', REPO, *a], capture_output=True, text=True).stdout.strip()
    sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()[:16]
    lines = [f"# Provenance - {datetime.datetime.now().astimezone().isoformat(timespec='seconds')}", '',
             f"- AutoSDLS HEAD `{git('rev-parse', 'HEAD')}`, dirty: {bool(git('status', '--porcelain'))} "
             f"(diff sha256 `{hashlib.sha256(git('diff').encode()).hexdigest()[:16]}`, saved as autosdls-local.patch)",
             f"- jar `{sha(JAR)}`; base config `{BASE_CFG_PATH}` `{sha(BASE_CFG_PATH)}`; plan `{sha(PLAN_PATH)}`",
             f"- java: {subprocess.run(['java', '-version'], capture_output=True, text=True).stderr.splitlines()[0]}",
             f"- host: {' '.join(os.uname()[i] for i in (0, 2, 4))}, {os.cpu_count()} cpus, "
             f"jobs {JOBS}, memory budget {BUDGET:.1f}G", '', '## Targets']
    with open(os.path.join(OUT, 'autosdls-local.patch'), 'w') as f:
        f.write(git('diff'))
    for t in targets.values():
        img = t['image']
        iid = subprocess.run(['docker', 'image', 'inspect', '-f', '{{.Id}} {{.Created}}', img],
                             capture_output=True, text=True).stdout.strip() if img else ''
        lines += [f"- `{t['name']}`: adapter `{t['src']}`, image `{img}` {iid}",
                  f"  - env {t['env'] or '{}'}; initial {t['desc'].get('initial')}",
                  f"  - outputs {json.dumps(t['desc'].get('outputs'))}"]
    lines += ['', '## Plan', '```yaml', open(PLAN_PATH).read().rstrip(), '```']
    open(prov, 'w').write('\n'.join(lines) + '\n')
    shutil.copy(PLAN_PATH, os.path.join(OUT, 'plan.yaml'))

# ------------------------------------------------------------------------------- phase: learn
def cell_dir(t, area, tier):
    return os.path.join(t.get('root', OUT), 'runs', t['name'], area, tier)

def wp_estimate(n, inputs, k):
    return n * sum(inputs ** i for i in range(k + 2)) * max(n, 1)

def small_unit(t, area):
    """Stabilise with random-wp (bound doubling until the size repeats), then certify with
    random-wp+wpmethod at N = n + k (the wp-campaign.py procedure)."""
    T, C = tiers['small'], cell_dir(t, area, 'small')
    batches = areas[area]['small']
    sizes, stable, out = [], None, {}
    for rnd in range(T['rounds']):
        bound = T['bound0'] * 2 ** rnd
        rdir = os.path.join(C, f'stab-{rnd}')
        rc, info = learn(t, rdir, run_cfg(batches, 'ttt', 0, 'random-wp', bound, T['max_states']),
                         T['heap'], T['timeout'])
        if args.dry_run:
            break
        n = info and info.get('automaton_size')
        sizes.append(n)
        if rc != '0' or n is None:
            break
        if rnd >= 1 and sizes[-1] == sizes[-2]:
            stable = n
            break
    out['stabilise_sizes'] = sizes
    last = os.path.join(C, f'stab-{len(sizes) - 1}') if sizes else None
    if args.dry_run:
        rdir = os.path.join(C, 'certify')
        learn(t, rdir, run_cfg(batches, 'ttt', 0, 'random-wp+wpmethod', T['bound0'], 0), T['heap'], T['timeout'])
        post(t, rdir, T['heap'], T['timeout'])
        return
    if stable is not None:
        n_in = len((info_of(last) or {}).get('inputs', []))
        N = stable + T['k']
        est = wp_estimate(stable, n_in, T['k'])
        out['wp_estimate'] = est
        if est > float(T['max_wp_tests']):
            out['certify'] = f'NOT_CERTIFIED: estimated Wp suite {est:.3g} > {float(T["max_wp_tests"]):.3g}'
        else:
            rdir = os.path.join(C, 'certify')
            rc, info = learn(t, rdir, run_cfg(batches, 'ttt', 0, 'random-wp+wpmethod',
                                              T['bound0'] * 2 ** (len(sizes) - 1), N), T['heap'], T['timeout'])
            done = bool(info) and info.get('run_outcome', {}).get('final_conformance_completed') is True and rc == '0'
            n_c = info and info.get('automaton_size')
            if done and n_c is not None and n_c <= N:
                out['certify'] = f'CERTIFIED: Wp(N={N}), model {n_c} states'
            else:
                out['certify'] = f'NOT_CERTIFIED: rc={rc}, completed={done}, states={n_c}, N={N}'
            if info:
                last = rdir
    else:
        out['certify'] = 'NOT_CERTIFIED: size not stable'
    out['representative'] = os.path.relpath(last, OUT) if last else None
    if not args.dry_run:
        os.makedirs(C, exist_ok=True)
        json.dump(out, open(os.path.join(C, 'cell.json'), 'w'), indent=1)
    if last:
        post(t, last, T['heap'], T['timeout'])

def variant_unit(t, area, tier, variant, learner, seed, oracle, schedule=None, env=None, batches=None, do_post=True):
    T = tiers[tier]
    rdir = os.path.join(cell_dir(t, area, tier), variant)
    t = with_env(t, env, rdir + '.adapter')
    bound = T.get('bound', 20000)
    learn(t, rdir, run_cfg(batches or areas[area][tier], learner, seed, oracle, bound, T['max_states'], schedule),
          T['heap'], T['timeout'])
    if do_post:
        post(t, rdir, T['heap'], T['timeout'])

def units_for(tier):
    """(label, heap, thunk) for every unit of a tier."""
    out = []
    for t in targets.values():
        if not alive(t):
            continue
        for area in areas:
            if (tier not in areas[area] or tier not in t['tiers'] or not has_area(t, area)
                    or not selected(t['name'], area, tier)):
                continue
            T = tiers[tier]
            if tier == 'small':
                out.append((f"{t['name']}:{area}:small", T['heap'], lambda t=t, a=area: small_unit(t, a)))
                continue
            for seed, learner in itertools.product(T['seeds'], T['learners']):
                out.append((f"{t['name']}:{area}:{tier}:{learner}-s{seed}", T['heap'],
                            lambda t=t, a=area, l=learner, s=seed:
                            variant_unit(t, a, tier, f'{l}-s{s}', l, s, T['oracle'])))
            if T.get('control'):
                out.append((f"{t['name']}:{area}:{tier}:{T['control']}-ctrl", T['heap'],
                            lambda t=t, a=area: variant_unit(t, a, tier, f"{T['control']}-ctrl", 'ttt', 0,
                                                             T['control'])))
        rcx = t['reset_control']
        if tier == 'small' and rcx and selected(t['name'], rcx['area'], 'reset'):
            # same batches and oracle twice, only the reset policy differs; `diff` compares them
            for label, env in (('reinit', {}), ('alt', rcx['env'])):
                out.append((f"{t['name']}:{rcx['area']}:reset-{label}", tiers['small']['heap'],
                            lambda t=t, r=rcx, l=label, e=env:
                            variant_unit(t, r['area'], 'small', f'reset-{l}', 'ttt', 0, 'random-wp',
                                         schedule='end_only', env=e, batches=r.get('batches'),
                                         do_post=False)))
    if tier == 'small':
        return out
    # breadth first: variant k of every cell before variant k+1, so an interrupted run
    # (overnight, laptop) still has one model per cell
    cells = {}
    for u in out:
        cells.setdefault(u[0].rsplit(':', 1)[0], []).append(u)
    return [u for row in itertools.zip_longest(*cells.values()) for u in row if u]

def run_units(units):
    def go(u):
        label, heap, fn = u
        need = parse_mem(heap) + 1
        got = POOL.acquire(need) if not args.dry_run else 0
        try:
            status(label, 'start', '', '')
            fn()
        except Exception as e:      # one broken unit must not take the campaign down
            status(label, 'EXCEPTION', repr(e), '')
        finally:
            if not args.dry_run:
                POOL.release(got)
    if args.dry_run:
        for u in units:
            print(f"== {u[0]} (heap {u[1]})")
            go(u)
        return
    with ThreadPoolExecutor(max_workers=max(1, JOBS)) as ex:
        list(ex.map(go, units))

# ------------------------------------------------------------------------------- phase: extras
def extras():
    units = []
    ex = plan.get('extras') or {}
    for t in targets.values():
        if not target_selected(t['name'], 'extras') or not alive(t):
            continue
        E = os.path.join(OUT, 'extras', t['name'])
        if ex.get('attacks', True) and t['attacks']:
            cmd = [sys.executable, os.path.join(REPO, 'scripts/wp-campaign.py'), '--adapter', t['adapter'],
                   '--out', os.path.join(E, 'attacks'), '--jar', JAR, '--config', BASE_CFG_PATH,
                   '--timeout', str(tiers['small']['timeout'])]
            if ex.get('attack_ids'):
                cmd += ['--attacks', ex['attack_ids']]
            units.append((f"{t['name']}:extras:attacks", '8g',
                          lambda E=E, cmd=cmd, t=t: step(E, 'attacks', cmd, ex.get('attacks_timeout', 172800), t['env'])))
        qs = t['questions'] if t['questions'] is not None else ex.get('questions')
        if qs:
            qbase = os.path.join(E, 'questions')
            qout = qbase
            attempt = 1
            while os.path.exists(qout):
                attempt += 1
                qout = f'{qbase}-attempt-{attempt}'
            qt = with_env(t, ex.get('questions_env'), qout + '.adapter')
            cmd = [sys.executable, os.path.join(REPO, 'scripts/question_scenarios.py'), '--adapter', qt['adapter'],
                   '--out', qout, '--questions', qs, '--burst', str(ex.get('burst', 64))]
            units.append((f"{t['name']}:extras:questions", '1g',
                          lambda E=E, cmd=cmd, qt=qt: step(E, 'questions', cmd, 14400, qt['env'])))
    run_units(units)

# ------------------------------------------------------------------------------- phase: discover
def finished_models(t, area, tier):
    C = cell_dir(t, area, tier)
    if not os.path.isdir(C):
        return []
    return sorted(os.path.join(C, d) for d in os.listdir(C)
                  if os.path.exists(os.path.join(C, d, 'm.dot')) and not d.startswith('reset-'))

def discover():
    units = []
    for t in targets.values():
        if not alive(t):
            continue
        for area in areas:
            for tier in ('small', 'mid', 'big'):
                if tier not in areas[area] or not has_area(t, area) or not selected(t['name'], area, tier):
                    continue
                runs = finished_models(t, area, tier)
                if not runs and not args.dry_run:
                    continue
                D = os.path.join(OUT, 'discover', t['name'], f'{area}-{tier}')
                cfg = copy.deepcopy(yaml.safe_load(open(runs[0] + '.yaml'))) if runs else run_cfg(
                    areas[area].get(tier, []), 'ttt', 0, 'random-wp', 1000, 6)
                cfg['discovery'] = dict({
                    'sources': [{'id': os.path.basename(r), 'model': os.path.join(r, 'm.dot'),
                                 'context': os.path.join(r, 'm_info.json'), 'role': 'guide'} for r in runs],
                    # multi-GB traces (L# on ~100 states) overflow discover's import hash; the models still guide
                    'traces': [tr for tr in (os.path.join(r, 'm_trace.log') for r in runs)
                               if os.path.exists(tr) and 0 < os.path.getsize(tr) < 256 << 20],
                    'model_mutants': {'enabled': True, 'max_per_source': 500},
                }, **(plan.get('discovery') or {}))
                cfg_path = D + '.yaml'
                heap = tiers['mid']['heap']
                def go(D=D, cfg=cfg, cfg_path=cfg_path, t=t, heap=heap):
                    if not args.dry_run:
                        os.makedirs(os.path.dirname(D), exist_ok=True)
                        yaml.safe_dump(cfg, open(cfg_path, 'w'), sort_keys=False)
                    step(os.path.dirname(D), os.path.basename(D),
                         java(heap, 'discover', '--adapter', t['adapter'], '-c', cfg_path, '-o', D),
                         tiers['mid']['timeout'], t['env'], verdict_codes=('1', '3'))
                units.append((f"{t['name']}:{area}:{tier}:discover", heap, go))
    run_units(units)

# ------------------------------------------------------------------------------- phase: diff
def representative(t, area, tier):
    """The model a cell is compared by: the certified model (small), else the converged run with
    the most states, preferring ttt-s0 on a tie."""
    cell = os.path.join(cell_dir(t, area, tier), 'cell.json')
    if os.path.exists(cell):
        r = json.load(open(cell)).get('representative')
        root = t.get('root', OUT)
        if r and os.path.exists(os.path.join(root, r, 'm.dot')):
            return os.path.join(root, r)
    best = None
    for r in finished_models(t, area, tier):
        i = info_of(r) or {}
        key = (i.get('run_outcome', {}).get('final_conformance_completed') is True,
               i.get('automaton_size') or 0, os.path.basename(r) == 'ttt-s0')
        if best is None or key > best[0]:
            best = (key, r)
    return best and best[1]

def coarse(dot_in, dot_out):
    """Accept/reject view: OK stays OK, every other output becomes REJECT (sinks keep their name)."""
    keep = {'OK', 'REFUSED', 'NO_RESPONSE'}
    with open(dot_in) as f, open(dot_out, 'w') as g:
        for line in f:
            m = re.match(r'(\s*\w+\s*->\s*\w+\s*\[label="[^/]+?\s*/\s*)([^"]+?)("\].*)', line, re.S)
            if m and m.group(2).strip() not in keep:
                line = m.group(1) + 'REJECT' + m.group(3)
            g.write(line)

def diff_pair(D, label, a, b, na, nb):
    os.makedirs(D, exist_ok=True)
    step(D, f'{label}', java('2g', 'diff', a, b, '--names', f'{na},{nb}', '--json', os.path.join(D, label + '.json')),
         1800, log_name=label, verdict_codes=('1',))

def diffs():
    D0 = os.path.join(OUT, 'diffs')
    tnames = list(targets)
    for t in targets.values():
        for area in areas:
            tiers_here = [x for x in ('small', 'mid', 'big') if finished_models(t, area, x)]
            for tier in tiers_here:
                runs = finished_models(t, area, tier)
                S = os.path.join(D0, 'stability', t['name'], f'{area}-{tier}')
                for a, b in itertools.combinations(runs, 2):       # same SUT, same alphabet
                    na, nb = os.path.basename(a), os.path.basename(b)
                    step(S, f'{na}--{nb}', java('2g', 'compare', os.path.join(a, 'm.dot'), os.path.join(b, 'm.dot')),
                         1800, verdict_codes=('1',))
            for x, y in itertools.combinations(tiers_here, 2):     # widening: shared symbols only
                ra, rb = representative(t, area, x), representative(t, area, y)
                if ra and rb:
                    diff_pair(os.path.join(D0, 'widening', t['name'], area), f'{x}--{y}',
                              os.path.join(ra, 'm.dot'), os.path.join(rb, 'm.dot'), x, y)
            rc = t['reset_control']
            if rc and rc['area'] == area:
                a, b = (os.path.join(cell_dir(t, area, 'small'), f'reset-{s}', 'm.dot') for s in ('reinit', 'alt'))
                if os.path.exists(a) and os.path.exists(b):
                    diff_pair(os.path.join(D0, 'reset', t['name']), area, a, b, 'reinit', 'alt')
    # cross-target double switch: each side as the reference, fine (abstract outputs) and coarse
    everyone = dict(targets, **peers)
    for ta, tb in itertools.combinations(list(everyone), 2):
        if everyone[ta].get('peer') and everyone[tb].get('peer'):
            continue                         # both learned elsewhere: that campaign diffs them
        if plan.get('cross') and [ta, tb] not in plan['cross'] and [tb, ta] not in plan['cross']:
            continue
        for area in areas:
            for tier in ('small', 'mid', 'big'):
                ra, rb = representative(everyone[ta], area, tier), representative(everyone[tb], area, tier)
                if not (ra and rb):
                    continue
                X = os.path.join(D0, 'cross', f'{ta}--{tb}', f'{area}-{tier}')
                os.makedirs(X, exist_ok=True)
                ma, mb = os.path.join(ra, 'm.dot'), os.path.join(rb, 'm.dot')
                ca, cb = os.path.join(X, f'{ta}.coarse.dot'), os.path.join(X, f'{tb}.coarse.dot')
                coarse(ma, ca); coarse(mb, cb)
                json.dump({ta: ra, tb: rb},
                          open(os.path.join(X, 'models.json'), 'w'), indent=1)
                diff_pair(X, f'fine-{ta}-ref', ma, mb, ta, tb)
                diff_pair(X, f'fine-{tb}-ref', mb, ma, tb, ta)
                diff_pair(X, f'coarse-{ta}-ref', ca, cb, ta, tb)
                diff_pair(X, f'coarse-{tb}-ref', cb, ca, tb, ta)

# ------------------------------------------------------------------------------- main
def main():
    if not args.dry_run:
        os.makedirs(OUT, exist_ok=True)
    status('campaign', 'phases', ','.join(phases), f'jobs={JOBS} budget={BUDGET:.1f}G')
    if 'preflight' in phases:
        preflight()
    if 'learn' in phases:
        run_units(units_for('small') + units_for('mid'))
    if 'extras' in phases:
        extras()
    if 'discover' in phases:
        discover()
    if 'diff' in phases and not args.dry_run:
        diffs()
    if 'analyse' in phases:
        step(OUT, 'analyse', [sys.executable, os.path.join(REPO, 'scripts/analyse-campaign.py'), OUT,
                              '--plan', PLAN_PATH], 7200)
    if 'big' in phases:
        if plan.get('big'):
            areas['big'] = {'big': plan['big']}
            run_units(units_for('big'))
            if 'analyse' in phases and not args.dry_run:
                if os.path.exists(os.path.join(OUT, 'analyse.rc')):
                    os.remove(os.path.join(OUT, 'analyse.rc'))
                step(OUT, 'analyse', [sys.executable, os.path.join(REPO, 'scripts/analyse-campaign.py'), OUT,
                                      '--plan', PLAN_PATH], 7200)
    status('campaign', 'done', '', '')

main()
