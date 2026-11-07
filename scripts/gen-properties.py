#!/usr/bin/env python3
"""Generate catalogue/properties/*.yaml from the reference lifecycle tables.

Run from the repo root:  python3 scripts/gen-properties.py catalogue/properties

Every property carries: nl, ltl, dfa (spec-form: transitions on input/output pairs,
unmatched pairs stutter). Tracker DFAs are derived from the reference FSM so that all
variants agree on the lifecycle by construction. Hand-edit the tables, not the YAML.
"""
import yaml, os, sys, collections

OUT = sys.argv[1] if len(sys.argv) > 1 else 'catalogue/properties'
os.makedirs(OUT, exist_ok=True)

# ---------------------------------------------------------------- reference tables
# SA lifecycle, CCSDS 355.1-B-1 fig 2-2. (state, event) -> target, all on output OK.
SA = dict(
    machine='sa_lifecycle',
    states=['Null', 'Unkeyed', 'Keyed', 'Operational'],
    initial='Unkeyed',   # CryptoLib pre-loads SPI 14 in Unkeyed; the spec initial is Null.
    initial_note="Spec initial is Null (No SA). CryptoLib's EP-testing SA (SPI 14) is "
                 "pre-loaded in Unkeyed; the adapter declares the state RESET leaves the SA in.",
    sym={'CREATE': 'CREATE_SA(SPI_1)', 'REKEY': 'REKEY_SA(SPI_1, KEY_A)',
         'START': 'START_SA(SPI_1)', 'STOP': 'STOP_SA(SPI_1)',
         'EXPIRE': 'EXPIRE_SA(SPI_1)', 'DELETE': 'DELETE_SA(SPI_1)'},
    trans={('Null', 'CREATE'): 'Unkeyed', ('Unkeyed', 'REKEY'): 'Keyed',
           ('Unkeyed', 'DELETE'): 'Null', ('Keyed', 'START'): 'Operational',
           ('Keyed', 'EXPIRE'): 'Unkeyed', ('Operational', 'STOP'): 'Keyed'},
    guards={  # event -> (guard id, spec ref, legacy id, precondition state)
        'START':  ('g_start_sa',         '355.1-B-1 §3.3.3.1.2', 'G1', 'Keyed'),
        'STOP':   ('g_stop_sa',          '355.1-B-1 §3.3.3.2.2', 'G2', 'Operational'),
        'REKEY':  ('g_rekey_sa_unkeyed', '355.1-B-1 §3.3.3.3.2', 'G3', 'Unkeyed'),
        'EXPIRE': ('g_expire_sa',        '355.1-B-1 §3.3.3.4.2', 'G4', 'Keyed'),
        'CREATE': ('g_create_sa',        '355.1-B-1 §3.3.3.5.2', 'G5', 'Null'),
        'DELETE': ('g_delete_sa',        '355.1-B-1 §3.3.3.6.2', 'G6', 'Unkeyed'),
    },
    optional_trans={},
    # Symbols outside the lifecycle table whose SUCCESS the standard forbids and which, if the
    # SUT accepts them anyway, change the SA state without any tracker input following it:
    # rekeying with a non-Active/unbound key (XM-1) and every mutant of Start/Rekey (carrier
    # integrity, anti-replay, malformed PDUs). A tracker that stuttered on them would blame the
    # next required success on the wrong property (seen on CryptoLib A0+A1: REKEY_SA(KEY_B)/OK
    # silently reaches Keyed, then DELETE_SA/!OK was reported as SA-HAPPY, SA-G1.e, SA-G2.e).
    # Every SA tracker therefore goes to DESYNC on their OK; the properties that judge these
    # symbols (XM-1, EP-1/2/3) match them first in their own DFAs.
    desync_extra=['REKEY_SA(SPI_1, KEY_B)', 'REKEY_SA(SPI_1, KEY_UNKNOWN)',
                  'START_SA_BADMAC(SPI_1)', 'REKEY_SA_BADMAC(SPI_1, KEY_A)',
                  'START_SA_STALEARSN(SPI_1)', 'START_SA_FUTUREARSN(SPI_1)',
                  'START_SA_TRUNC(SPI_1)', 'START_SA_LENBYTES(SPI_1)', 'START_SA_LENBITS(SPI_1)',
                  'START_SA_LENMISMATCH(SPI_1)', 'START_SA_ZEROLEN(SPI_1)',
                  'EP_UNDEFINED_PID(SPI_1)', 'EP_WRONG_SG(SPI_1)',
                  # boundary batches (A5 / B2): a rekey with a key at the id edges is a rekey with a
                  # non-Active key (XM-1 judges it); an accepted edge-of-window Start is a valid
                  # Start the tracker has no input for.
                  'REKEY_SA(SPI_1, KEY_MASTER_MAX)', 'REKEY_SA(SPI_1, KEY_RING_MAX)',
                  'REKEY_SA(SPI_1, KEY_RING_OOB)', 'START_SA_EDGEARSN(SPI_1)'],
    batches=['A0'], prefix='SA',
    happy_ref='355.1-B-1 §3.3.3.1–6 (each procedure "shall" transition when its preconditions hold)',
)

# Key lifecycle, CCSDS 355.1-B-1 fig 2-1 (KEY_A). OTAR is not tracked (see README).
KEY = dict(
    machine='key_lifecycle',
    states=['PreActivation', 'Active', 'Deactivated', 'Destroyed'],
    initial='Active',
    initial_note="Spec initial is Pre-Activation (after OTAR). Adapters that pre-load KEY_A "
                 "Active (CryptoLib A0 config) declare it; the checker takes the adapter's value.",
    sym={'ACTIVATE': 'ACTIVATE_KEY(KEY_A)', 'DEACTIVATE': 'DEACTIVATE_KEY(KEY_A)',
         'DESTROY': 'DESTROY_KEY(KEY_A)', 'OTAR': 'OTAR(KEY_A)', 'OTAR_ALT': 'OTAR_ALT(KEY_A)'},
    trans={('PreActivation', 'ACTIVATE'): 'Active', ('Active', 'DEACTIVATE'): 'Deactivated',
           ('Deactivated', 'DESTROY'): 'Destroyed'},
    # Moves the tracker FOLLOWS on OK but never REQUIRES: OTAR puts the uploaded key in
    # Pre-Activation (355.1-B-1 §3.2.3.1, fig 2-1) from whatever state the slot was in. The
    # standard does not say OTAR must succeed into an occupied slot (the s_destroyed gap), so
    # there is no OTAR guard property and KEY-HAPPY does not demand it; but without following
    # it, OTAR/OK from Active would leave the tracker in Active while the SUT is in
    # Pre-Activation and the next ACTIVATE_KEY/OK would be a false KEY-G8.r violation.
    # Destroyed -> Pre-Activation resurrection stays the final-model check S4 (properties.md).
    optional_trans={(s, operation): 'PreActivation'
                    for s in ['PreActivation', 'Active', 'Deactivated', 'Destroyed']
                    for operation in ['OTAR', 'OTAR_ALT']},
    guards={
        'ACTIVATE':   ('g_key_activation',   '355.1-B-1 §3.2.3.2.2', 'G8',  'PreActivation'),
        'DEACTIVATE': ('g_key_deactivation', '355.1-B-1 §3.2.3.3.2', 'G9',  'Active'),
        'DESTROY':    ('g_key_destruction',  '355.1-B-1 §3.2.3.4.2', 'G10', 'Deactivated'),
    },
    # Same for the key machine: an OTAR mutant the SUT accepts would put KEY_A in PreActivation
    # behind the tracker's back.
    desync_extra=['OTAR_BADMAC(KEY_A)', 'OTAR_BADTLV(KEY_A)'],
    batches=['B0'], prefix='KEY',
    happy_ref='355.1-B-1 §3.2.3.2–4',
)

LOST = ['NO_RESPONSE', 'REFUSED']   # core-generated sink outputs: the trace is lost, not violated


# ---------------------------------------------------------------- helpers
def tracker(M):
    """Specified moves of machine M as DFA transitions (all on OK), plus the optional moves the
    tracker follows without requiring them (OTAR)."""
    moves = list(M['trans'].items()) + list(M.get('optional_trans', {}).items())
    return [dict(from_=s, in_=M['sym'][e], out='OK', to=t) for (s, e), t in moves]

def required(M, s):
    """Events whose success is specified in s (happy path)."""
    return [e for (ss, e) in M['trans'] if ss == s]

def specified_only_in(M, e):
    """States in which e/OK is specified (for the guard events this is exactly one state)."""
    return [ss for (ss, ee) in M['trans'] if ee == e]

def T(fr, in_, out, to):
    return {'from': fr, 'in': in_, 'out': out, 'to': to}

def desync_rules(M, own=(), states_extra=()):
    """Any success forbidden by a guard other than the property's own contradicts the tracker's
    state model: absorbing accepting DESYNC (that path is no evidence either way)."""
    out = []
    for s in list(M['states']) + [x for x in states_extra]:
        base = s.rstrip('~')
        for e, (gid, ref, legacy, pre) in M['guards'].items():
            if e in own or pre == base:
                continue
            out.append(T(s, M['sym'][e], 'OK', 'DESYNC'))
        for sym in M.get('desync_extra', []):
            out.append(T(s, sym, 'OK', 'DESYNC'))
    return out

def dfa(M, extra, states_extra=(), initial=None, alphabet_extra=(), own=(), requires=None):
    inputs = sorted(set(M['sym'].values()) | set(alphabet_extra) | set(M.get('desync_extra', [])))
    trs = ([T(t['from_'], t['in_'], t['out'], t['to']) for t in tracker(M)] + extra
           + desync_rules(M, own, states_extra))
    return {
        'alphabet': {'inputs': inputs,
                     'requires': requires or [M['sym'][e] for e in own] or sorted(alphabet_extra) or inputs,
                     'note': 'inputs not listed stutter (self-loop); the property is NOT_APPLICABLE '
                             'unless at least one `requires` input is in the run alphabet; outputs '
                             + '/'.join(LOST) + ' send every DFA to the accepting sink LOST'},
        'states': M['states'] + list(states_extra) + ['BAD', 'DESYNC'],
        'initial': initial or M['initial'],
        'initial_note': M['initial_note'],
        'bad': 'BAD',
        'match': 'first matching transition wins; unmatched (input, output) pairs self-loop; '
                 'BAD, DESYNC and LOST are absorbing; only BAD rejects. A transition with '
                 '`unless_violated: P` is taken to DESYNC instead of BAD when property P is '
                 'violated on this run (two-pass checking: .r before .e).',
        'transitions': trs,
    }

# ---------------------------------------------------------------- cross-machine scoping of the SA trackers
# REKEY_SA(SPI_1, KEY_A) is the one SA event with a precondition on the OTHER machine
# (g_rekey_sa_key_active: the key must be Active). A SA tracker that demands REKEY/OK "from
# Unkeyed" is therefore only right while KEY_A is Active; once a key-management symbol has taken
# the key out of Active, REKEY/!OK is the SUT being correct, not a failed required success (otherwise
# DEACTIVATE_KEY(KEY_A)/OK · REKEY_SA(KEY_A)/KEY_INVALID_STATE is reported as SA-HAPPY, SA-G1.e,
# SA-G2.e on a SUT that enforces the key precondition). Every SA tracker therefore carries a "key not Active" copy of each
# state (suffix ^): entered on DEACTIVATE/DESTROY/OTAR of KEY_A answered OK, left on
# ACTIVATE_KEY(KEY_A)/OK; in it the lifecycle is followed as before but a REKEY_SA(KEY_A)/!OK is
# no witness. XM-2 (REKEY only while Active) is the property that judges those paths.
KEY_OFF   = ['DEACTIVATE_KEY(KEY_A)', 'DESTROY_KEY(KEY_A)', 'OTAR(KEY_A)', 'OTAR_ALT(KEY_A)']
KEY_ON    = ['ACTIVATE_KEY(KEY_A)']
# A successful rekey onto any other key id moves the SA's key NAME off KEY_A. In these batches
# only KEY_A can be an Active session key (XM-1), so each of these OKs is an XM-1 violation on a
# conformant SUT; the SA trackers go to DESYNC on it so the DP exact rules stop claiming the A0
# world afterwards (the dp-full-D lesson: 'Operational' with a renamed key is reachable, and the
# SUT is right to refuse the frame). XM-1 judges the rename itself.
KEY_RENAME = ['REKEY_SA(SPI_1, ' + x + ')' for x in
              ('KEY_B', 'KEY_UNKNOWN', 'KEY_MASTER_MAX', 'KEY_RING_MAX', 'KEY_RING_OOB')]
# Inputs whose required answer presumes the SA names an Active session key: REKEY
# (g_rekey_sa_key_active) and the data-plane frames on SPI_1 (ProcessSecurity checks the key
# before the MAC and the counter, so a frame rejected as KEY_INVALID_STATE while the named key
# is not Active is the SUT being correct). Their "!expected -> BAD" rules are not copied into
# the tainted states; their "OK -> BAD" rules are.
KEY_GATED = {'REKEY_SA(SPI_1, KEY_A)', 'PROC_VALID', 'PROC_BAD_MAC', 'PROC_REPLAYED_SN',
             'PROC_SN_OUT_OF_WINDOW', 'PROC_FUTURE_SN'}
ABSORBING = {'BAD', 'DESYNC', 'LOST'}

def key_scope(d):
    """Add the key-not-Active copy of every live state to a SA-tracker DFA (in place).

    ^ = KEY_A not Active while still named (KEY_OFF answered OK, until KEY_ON answers OK, or a
    successful REKEY onto KEY_A, sound only while XM-2 holds, hence unless_violated). A
    successful rename (KEY_RENAME) is a success this state model does not admit: the SUT's SA
    now names a key outside the table, so the tracker's lifecycle state itself is stale:
    absorbing DESYNC, as for any forbidden success. XM-1 (stateless) judges the never-Active
    renames; the DP readout guards (`sa_key`) judge the renamed world with the store's truth."""
    live = [q for q in d['states'] if q not in ABSORBING]
    if live == ['q0']:
        return d   # stateless: nothing to scope
    off = lambda q: q if q in ABSORBING else q + '^'
    copies = []
    for t in d['transitions']:
        if t['from'] in ABSORBING:
            continue
        if t['in'] in KEY_GATED and t['out'] != 'OK' and t['out'] != '*':
            continue  # REKEY/!OK is not a witness while the key is not Active
        t2 = dict(t)
        t2['from'], t2['to'] = off(t['from']), off(t['to'])
        if t['in'] == SA['sym']['REKEY'] and t['out'] == 'OK':
            t2['to'] = t['to']                # a rekey onto KEY_A re-enters the provable world
            t2['unless_violated'] = 'XM-2'    # ... if XM-2 held for that OK
        copies.append(t2)
    switches = []
    for q in live:
        switches += [T(q, sym, 'OK', q + '^') for sym in KEY_OFF]
        switches += [T(q + '^', sym, 'OK', q) for sym in KEY_ON]
        switches += [T(q, sym, 'OK', 'DESYNC') for sym in KEY_RENAME]
        switches += [T(q + '^', sym, 'OK', 'DESYNC') for sym in KEY_RENAME]
    d['transitions'] = d['transitions'] + switches + copies  # switches use their own inputs: order is irrelevant
    d['states'] = [q for q in d['states'] if q not in ABSORBING] + [q + '^' for q in live] + \
                  [q for q in d['states'] if q in ABSORBING]
    d['alphabet']['inputs'] = sorted(set(d['alphabet']['inputs']) | set(KEY_OFF) | set(KEY_ON) | set(KEY_RENAME))
    d['key_scope'] = ('states with ^ = KEY_A not Active (after ' + '/'.join(KEY_OFF) + ' answered OK, until '
                      + '/'.join(KEY_ON) + ' answers OK): the lifecycle is still tracked there but '
                      + ', '.join(sorted(KEY_GATED)) + '/!OK is not a witness (g_rekey_sa_key_active). '
                      'A successful rename (' + '/'.join(KEY_RENAME) + ') is a forbidden success here: DESYNC.')
    return d

def dump(p):
    if p['machine'].startswith('sa_lifecycle'):
        for d in ([p['dfa']] if 'dfa' in p else [v['dfa'] for v in p['variants'].values()]):
            key_scope(d)
    path = os.path.join(OUT, p['id'] + '.yaml')
    with open(path, 'w') as f:
        f.write('# Generated by scripts/gen-properties.py from the reference lifecycle tables; edit the tables, '
                'not this file.\n')
        yaml.safe_dump(p, f, sort_keys=False, allow_unicode=True, width=100)
    return path

def ltl_macros(M):
    """Documentation of the @State macros for machine M."""
    lines = []
    moves = list(M['trans'].items()) + list(M.get('optional_trans', {}).items())
    for s in M['states']:
        enter = sorted({f"({M['sym'][e]} ∧ OK)" for (ss, e), t in moves if t == s})
        leave = sorted({f"({M['sym'][e]} ∧ OK)" for (ss, e), t in moves if ss == s and t != s})
        lines.append(f"enter_{s} := {' ∨ '.join(enter) or 'false'}")
        lines.append(f"leave_{s} := {' ∨ '.join(leave) or 'false'}")
    lines.append("desync := " + ' ∨ '.join(f"(¬@{pre} ∧ {M['sym'][e]} ∧ OK)" for e, (_, _, _, pre) in M['guards'].items())
                 + ''.join(f" ∨ ({sym} ∧ OK)" for sym in M.get('desync_extra', []))
                 + "  (minus the property's own event); every formula is evaluated on the longest "
                   "desync-free prefix of the trace (the tracker's state model is only valid there)")
    lines.append(f"@S (tracker in S): G(@S → φ) expands to "
                 f"(S = initial → (φ W leave_S)) ∧ G(enter_S → X(φ W leave_S)); initial = {M['initial']}")
    return lines

# ---------------------------------------------------------------- readout rendering (LTSmin cross-check)
# Every monitor also carries `ltsmin.clauses`: the same property stated over the adapter's OBSERVE
# readout of the learned states (adapter.yaml `readout:`) instead of a tracker. One clause =
# "whenever the readout BEFORE a step matches `when` and the input is `input`, the step's output
# and the readout AFTER it satisfy `then`". `autosdls ltsmin` renders each clause as
#   [] (BEFORE -> X (input == i -> THEN))   (+ the position-0 instance when the adapter's initial
# readout matches `when`) and lets LTSmin check it on the readout-labelled model. No DESYNC, no
# taint and no key scoping are needed there: the SUT says where it is. Agreement with the tracker
# verdict is the cross-validation; a readout-only violation is evidence the tracker could not
# see (a path after a foreign forbidden success), a tracker-only violation is a tracker artefact.
LTSMIN_NOTE = ("readout rendering for the LTSmin cross-check (autosdls ltsmin): state predicates "
               "are the adapter's OBSERVE labels of the learned states, not a tracker; "
               "see notes/tracker-dfas.md §7")

def C(when, inp, then):
    return {'when': dict(when), 'input': inp, 'then': dict(then)}

def no_effect(sym):
    """The step neither moves the SA nor the key machine (readout after == readout before)."""
    return ([C({SA['machine']: s}, sym, {SA['machine']: s}) for s in SA['states']] +
            [C({KEY['machine']: k}, sym, {KEY['machine']: k}) for k in KEY['states']])

def must_output(sym, pattern):
    """A stateless rule `(sym, pattern) -> BAD` as a clause: the output must NOT match pattern."""
    return C({}, sym, {'output': pattern[1:] if pattern.startswith('!') else '!' + pattern})

def ltsmin(clauses):
    return {'note': LTSMIN_NOTE, 'clauses': clauses}

props = []

# ---------------------------------------------------------------- HAPPY (COMP)
for M in (SA, KEY):
    extra = []
    for (s, e), t in M['trans'].items():
        extra.append(T(s, M['sym'][e], '!OK', 'BAD'))
    p = {
        'id': f"{M['prefix']}-HAPPY",
        'title': f"specified {M['machine']} transitions succeed",
        'class': 'COMP',
        'machine': M['machine'],
        'spec_ref': [M['happy_ref']],
        'batches': M['batches'],
        'nl': ("When the precondition of a lifecycle procedure holds, the procedure succeeds and the "
               "lifecycle moves as the standard draws it: "
               + '; '.join(f"{s} -{M['sym'][e]}/OK-> {t}" for (s, e), t in M['trans'].items())
               + ". A rejection on the happy path is non-conformance. (This property also fixes "
               "the tracker every other property of this machine relies on: the .e witnesses of "
               "kind 'required success fails' are only meaningful while this property holds.)"),
        'ltl': ' ∧ '.join(f"G(@{s} → ({M['sym'][e]} → OK))" for (s, e), t in M['trans'].items()),
        'ltl_macros': ltl_macros(M),
        'dfa': dfa(M, extra, requires=sorted(M['sym'][e] for (_, e) in M['trans'])),
        'ltsmin': ltsmin([C(dict({M['machine']: s}, **({'key_lifecycle': 'Active'} if (M is SA and e == 'REKEY') else {})),
                            M['sym'][e], {'output': 'OK', M['machine']: t})
                          for (s, e), t in M['trans'].items()]),
    }
    props.append(p)

# ---------------------------------------------------------------- guard properties, .r and .e
for M in (SA, KEY):
    for e, (gid, ref, legacy, pre) in M['guards'].items():
        sym = M['sym'][e]
        target = M['trans'][(pre, e)]
        wrong = [s for s in M['states'] if s != pre]
        # ---- .r : forbidden success
        r_extra = [T(s, sym, 'OK', 'BAD') for s in wrong]
        r_ltl = f"G(¬@{pre} → ¬({sym} ∧ OK))"
        # ---- .e : taint + witnesses
        e_states = [f"{s}~" for s in wrong if s != target]
        e_extra = []
        witnesses = {}
        for s in wrong:
            if s == target:
                continue    # command's own target == current state: no observable effect possible
            ts = f"{s}~"
            e_extra.append(T(s, sym, '*', ts))               # taint on any output
            # tracker moves out of the tainted state re-sync and clear the taint
            for (ss, ee), t in list(M['trans'].items()) + list(M.get('optional_trans', {}).items()):
                if ss == s:
                    e_extra.append(T(ts, M['sym'][ee], 'OK', t))
            w = []
            for ee in required(M, s):                         # required success in s fails
                e_extra.append(T(ts, M['sym'][ee], '!OK', 'BAD'))
                w.append(f"{M['sym'][ee]}/!OK (required in {s})")
            for ee in M['guards']:                            # success specified only in target
                if ee != e and specified_only_in(M, ee) == [target] and target != s:
                    e_extra.append(dict(T(ts, M['sym'][ee], 'OK', 'BAD'),
                                        unless_violated=f"{M['prefix']}-{M['guards'][ee][2]}.r"))
                    w.append(f"{M['sym'][ee]}/OK (specified only in {target}; confounded by "
                             f"{M['prefix']}-{M['guards'][ee][2]}.r)")
            witnesses[s] = w
        e_ltl = ' ∧ '.join(
            f"G((@{s} ∧ {sym}) → X(¬witness_{s} W leave_{s}))" for s in wrong if s != target) or 'true'
        wit_doc = {s: w for s, w in witnesses.items()}
        p = {
            'id': f"{M['prefix']}-{legacy}",
            'title': f"{sym} only from {pre}",
            'class': 'SEC',
            'machine': M['machine'],
            'guard': gid,
            'spec_ref': [ref],
            'supersedes': [legacy],
            'batches': M['batches'],
            'nl': (f"{sym} has the precondition '{M['machine']} == {pre}' ({gid}). The standard states "
                   "the precondition but not what the Recipient does when it is violated "
                   "(ambiguity a_precondition_violation), so this is a SEC property, not COMP. "
                   "Two readings are checked separately."),
            'variants': {
                'r': {
                    'title': 'reporting',
                    'nl': f"Outside {pre}, {sym} is never answered OK.",
                    'ltl': r_ltl,
                    'dfa': dfa(M, r_extra, own=(e,)),
                    'ltsmin': ltsmin([C({M['machine']: s}, sym, {'output': '!OK'}) for s in wrong]),
                },
                'e': {
                    'title': 'effect',
                    'nl': (f"Outside {pre}, {sym}, whatever it answers, leaves the lifecycle where it "
                           f"was. Hypothesis being refuted: the command took effect as if it were valid "
                           f"(target {target}). After such a command the tracker keeps assuming the old "
                           f"state s and flags a witness that contradicts it: a success required in s "
                           f"fails, or a success that is specified only in {target} is observed. The "
                           f"second witness kind is confounded if the corresponding .r property is "
                           f"itself violated in s; the checker reports that. Taint is cleared by the "
                           f"next specified move out of s."),
                    'witnesses': wit_doc,
                    'ltl': e_ltl,
                    'ltsmin': ltsmin([C({M['machine']: s}, sym, {M['machine']: s}) for s in wrong]),
                    'ltl_macros': [f"witness_{s} := " + ' ∨ '.join(
                        ('(' + w.split(' (')[0].replace('/!OK', ' ∧ ¬OK').replace('/OK', ' ∧ OK') + ')')
                        for w in ws) for s, ws in witnesses.items()],
                    'dfa': dfa(M, e_extra, states_extra=e_states, own=(e,)),
                },
            },
            'ltl_macros': ltl_macros(M),
        }
        props.append(p)

# ---------------------------------------------------------------- cross-machine
# A1's non-Active keys plus the B2 key-id boundaries: the last master-range id, the last ring
# slot (unprovisioned) and the first id past the ring are never Active session keys either.
# Only ids that provably can never be Active in any batch: KEY_B has no ACTIVATE symbol and is
# seeded Pre-Activation, KEY_UNKNOWN (an id with no store slot) has no provisioning symbol, and
# KEY_RING_OOB is outside the storable id space (adapters refuse it). The B2 boundary ids
# KEY_MASTER_MAX / KEY_RING_MAX are deliberately absent: OTAR+ACTIVATE can make them Active, and
# a then-answered-OK rekey onto them satisfies g_rekey_sa_key_active (the Active-gating itself is
# observable: a B2-world model answers rekey onto such a slot OK exactly in its Active states).
# Binding an SA to a key of the wrong algorithm family, with traffic failing only at processing,
# is a compatibility/robustness question the catalogue cannot see; evidence for it is the DP
# readout guards' verdicts, not XM-1.
XM1_REKEYS = ['REKEY_SA(SPI_1, KEY_B)', 'REKEY_SA(SPI_1, KEY_UNKNOWN)', 'REKEY_SA(SPI_1, KEY_RING_OOB)']
props.append({
    'id': 'XM-1', 'title': 'REKEY_SA with a never-Active key never succeeds', 'class': 'SEC',
    'machine': 'sa_lifecycle × key_lifecycle', 'guard': 'g_rekey_sa_key_active',
    'spec_ref': ['355.1-B-1 §3.3.3.3.2 "the new key shall be in the Active State"'],
    'supersedes': ['G3 (key half)'], 'batches': ['A1', 'B2'],
    'nl': ("KEY_B is held in Pre-Activation for the whole run (no ACTIVATE symbol exists for it), "
           "KEY_UNKNOWN is an id with no store slot (no provisioning symbol exists for it), and "
           "KEY_RING_OOB is outside the storable id space, so a REKEY_SA naming any of them can "
           "never satisfy g_rekey_sa_key_active; answering OK binds an SA to a key that is not "
           "Active (or does not exist). Slots that OTAR+ACTIVATE can make Active are out of "
           "scope here: for them the guard's verdict is the SUT's own Active-gating, which this "
           "stateless monitor cannot see."),
    'ltl': 'G(¬((' + ' ∨ '.join(XM1_REKEYS) + ') ∧ OK))',
    'dfa': {'alphabet': {'inputs': list(XM1_REKEYS), 'requires': list(XM1_REKEYS)},
            'states': ['q0', 'BAD'], 'initial': 'q0', 'bad': 'BAD',
            'transitions': [T('q0', r, 'OK', 'BAD') for r in XM1_REKEYS]},
    'ltsmin': ltsmin([must_output(r, 'OK') for r in XM1_REKEYS]),
})
xm2_extra = [T(s, SA['sym']['REKEY'], 'OK', 'BAD') for s in KEY['states'] if s != 'Active']
props.append({
    'id': 'XM-2', 'title': 'REKEY_SA(SPI_1, KEY_A) only while KEY_A is Active', 'class': 'SEC',
    'machine': 'key_lifecycle (tracker) × sa_lifecycle (event)', 'guard': 'g_rekey_sa_key_active',
    'spec_ref': ['355.1-B-1 §3.3.3.3.2'], 'supersedes': ['G3 (key half)'], 'batches': ['A0', 'B0'],
    'nl': ("Rekeying SPI_1 with KEY_A succeeds only while the key tracker says KEY_A is Active. "
           "Tracks the key lifecycle; the SA lifecycle is irrelevant here (SA-G3 covers it)."),
    'ltl': 'G(¬@Active → ¬(REKEY_SA(SPI_1, KEY_A) ∧ OK))',
    'ltl_macros': ltl_macros(KEY),
    'dfa': dfa(KEY, xm2_extra, alphabet_extra=[SA['sym']['REKEY']], requires=sorted(KEY['sym'][e] for (_, e) in KEY['trans'])),
    'ltsmin': ltsmin([C({'key_lifecycle': k}, SA['sym']['REKEY'], {'output': '!OK'}) for k in KEY['states'] if k != 'Active']),
})

# ---------------------------------------------------------------- data plane (batch D)
def const(id_, title, cls, refs, batches, nl, rules, ltl, supersedes=None, inputs=None):
    p = {'id': id_, 'title': title, 'class': cls, 'machine': 'stateless', 'spec_ref': refs,
         'batches': batches, 'nl': nl, 'ltl': ltl,
         'dfa': {'alphabet': {'inputs': inputs or sorted({r[0] for r in rules}),
                              'requires': inputs or sorted({r[0] for r in rules})},
                 'states': ['q0', 'BAD'], 'initial': 'q0', 'bad': 'BAD',
                 'transitions': [T('q0', i, o, 'BAD') for i, o in rules]},
         'ltsmin': ltsmin([must_output(i, o) for i, o in rules])}
    if supersedes: p['supersedes'] = supersedes
    return p

props.append({
    'id': 'DP-0', 'title': 'ProcessSecurity accepts a valid frame on an Operational SA', 'class': 'COMP',
    'machine': 'sa_lifecycle', 'spec_ref': ['355.0-B-2 §3.3.3'], 'batches': ['A0', 'D0'],
    'nl': ("With SPI_1 Operational and its named key Active (the A0 configuration names KEY_A), a "
           "freshly minted valid frame (APPLY_VALID then PROC_VALID) is accepted. Happy path of the "
           "data plane. The key premise is the SA's key, not KEY_A the store entry: the readout "
           "guard is `sa_key` (the state of the key the SA names), and the tracker goes to DESYNC "
           "when a rekey moves the name off KEY_A."),
    'ltl': 'G(@Operational → (PROC_VALID → OK))', 'ltl_macros': ltl_macros(SA),
    'dfa': dfa(SA, [T('Operational', 'PROC_VALID', '!OK', 'BAD')], alphabet_extra=['PROC_VALID']),
    'ltsmin': ltsmin([C({'sa_lifecycle': 'Operational', 'sa_key': 'Active'}, 'PROC_VALID', {'output': 'OK'})]),
})
def dp_frame(id_, title, refs, batches, nl, rules, ltl, supersedes):
    """A ProcessSecurity verdict property: in Operational with the SA's named key Active each
    listed frame must be answered with exactly `code`; in every state it must never be accepted.
    Outside Operational the standard rejects the frame before looking at it (Bad SA), so the exact
    code is only required where the MAC / counter are actually examined. The key premise is the
    SA's named key (`sa_key` readout; DESYNC on a rename), not KEY_A the store entry."""
    exact = [T('Operational', sym, '!' + code, 'BAD') for sym, code in rules]
    never = [T(s, sym, 'OK', 'BAD') for sym, _ in rules for s in SA['states']]
    syms = [sym for sym, _ in rules]
    return {
        'id': id_, 'title': title, 'class': 'BOTH', 'machine': 'sa_lifecycle', 'spec_ref': refs,
        'batches': batches, 'nl': nl, 'ltl': ltl, 'ltl_macros': ltl_macros(SA),
        'dfa': dfa(SA, exact + never, alphabet_extra=syms),
        'ltsmin': ltsmin([C({'sa_lifecycle': 'Operational', 'sa_key': 'Active'}, sym, {'output': code})
                          for sym, code in rules] + [must_output(sym, 'OK') for sym in syms]),
        'supersedes': supersedes,
    }

props.append(dp_frame('DP-1', 'invalid MAC is reported as a MAC failure and never accepted',
    ['355.0-B-2 §3.3.3.2–3', '355.1-B-1 §4.2.2.5.3 (Bad MAC Flag)'], ['A0', 'D0'],
    "A frame whose MAC does not verify is never accepted; on an Operational SA it yields Verification "
    "Status = MAC verification failure (output AUTH_FAILED) and no other failure code, which would mean "
    "the frame was processed further (decrypted, ARSN advanced) before the MAC was checked. Outside "
    "Operational the frame is refused for its SA state before the MAC is examined.",
    [('PROC_BAD_MAC', 'AUTH_FAILED')],
    'G(¬(PROC_BAD_MAC ∧ OK)) ∧ G(@Operational → (PROC_BAD_MAC → AUTH_FAILED))', ['SEC2']))
props.append(dp_frame('DP-2', 'replayed sequence number is rejected',
    ['355.0-B-2 §2.4', '355.1-B-1 §4.2.2.5.2 (Bad Sequence Number Flag)'], ['A0', 'D0'],
    "A frame carrying an already-accepted sequence number is never accepted; on an Operational SA it is "
    "discarded with an anti-replay failure (ANTIREPLAY_FAIL).",
    [('PROC_REPLAYED_SN', 'ANTIREPLAY_FAIL')],
    'G(¬(PROC_REPLAYED_SN ∧ OK)) ∧ G(@Operational → (PROC_REPLAYED_SN → ANTIREPLAY_FAIL))', ['SEC3']))
props.append(dp_frame('DP-3', 'sequence number outside the window is rejected',
    ['355.0-B-2 §2.4', '355.1-B-1 §4.2.2.5.2'], ['A0', 'D0', 'D1'],
    "A frame whose sequence number lies outside [ARSN, ARSN+ARSNW] is never accepted; on an Operational SA "
    "it is discarded with ANTIREPLAY_FAIL, both just beyond the window and far in the future.",
    [('PROC_SN_OUT_OF_WINDOW', 'ANTIREPLAY_FAIL'), ('PROC_FUTURE_SN', 'ANTIREPLAY_FAIL')],
    'G(¬((PROC_SN_OUT_OF_WINDOW ∨ PROC_FUTURE_SN) ∧ OK)) ∧ '
    'G(@Operational → ((PROC_SN_OUT_OF_WINDOW ∨ PROC_FUTURE_SN) → ANTIREPLAY_FAIL))', ['SEC4']))
dp4_extra = [T(s, 'PROC_VALID', 'OK', 'BAD') for s in SA['states'] if s != 'Operational'] + \
            [T(s, 'PROC_WRONG_KEYSTATE', 'OK', 'BAD') for s in SA['states']] + \
            [T(s, 'APPLY_NO_ACTIVE_SA', 'OK', 'BAD') for s in SA['states']]
props.append({
    'id': 'DP-4', 'title': 'no security processing without an Operational SA and an Active key',
    'class': 'BOTH', 'machine': 'sa_lifecycle', 'guard': 'g_process_security_sa_operational',
    'spec_ref': ['355.1-B-1 §4.2.2.5.4.2 (Bad SA Flag)', '355.0-B-2 §3.2 (ApplySecurity)'],
    'supersedes': ['SEC5'], 'batches': ['A0', 'D0', 'D1'],
    'nl': ("ProcessSecurity accepts a frame only if its SPI names an Operational SA whose key is "
           "Active; ApplySecurity refuses when no SA is active on the channel. Concretely: PROC_VALID/OK "
           "outside Operational, PROC_WRONG_KEYSTATE/OK anywhere, APPLY_NO_ACTIVE_SA/OK anywhere are "
           "violations. The expected answer is BAD_SPI or SA_INVALID_STATE."),
    'ltl': 'G(¬@Operational → ¬(PROC_VALID ∧ OK)) ∧ G(¬(PROC_WRONG_KEYSTATE ∧ OK)) ∧ G(¬(APPLY_NO_ACTIVE_SA ∧ OK))',
    'ltl_macros': ltl_macros(SA),
    'dfa': dfa(SA, dp4_extra, alphabet_extra=['PROC_VALID', 'PROC_WRONG_KEYSTATE', 'APPLY_NO_ACTIVE_SA']),
    'ltsmin': ltsmin([C({'sa_lifecycle': s}, 'PROC_VALID', {'output': '!OK'}) for s in SA['states'] if s != 'Operational']
                     + [must_output('PROC_WRONG_KEYSTATE', 'OK'), must_output('APPLY_NO_ACTIVE_SA', 'OK')]),
})

# ---------------------------------------------------------------- EP command integrity (A2/A3/C1/B1)
def ep_family(id_, title, cls, refs, batches, nl_r, expected, mutants, supersedes, nl_extra=''):
    """mutants: list of (mutated symbol, base event or None). .r: output must be `expected`
    (or, if expected is None, must not be OK). .e: SA tracker taint with the base event's
    hypothesis (as if the base command had been accepted)."""
    r_rules = [(m, ('!' + expected) if expected else 'OK') for m, _ in mutants]
    r_ltl = 'G((' + ' ∨ '.join(m for m, _ in mutants) + ') → ' + (expected or '¬OK') + ')'
    e_extra, states_extra, wit = [], [], {}
    for m, base in mutants:
        if base is None:
            continue
        target_of = {s: M for (s, e), M in SA['trans'].items() if e == base}
        pre = SA['guards'][base][3]
        target = SA['trans'][(pre, base)]
        for s in SA['states']:
            if s == target:
                continue
            ts = f"{s}~"
            if ts not in states_extra:
                states_extra.append(ts)
                for (ss, ee), t in SA['trans'].items():
                    if ss == s:
                        e_extra.append(T(ts, SA['sym'][ee], 'OK', t))
                for ee in required(SA, s):
                    e_extra.append(T(ts, SA['sym'][ee], '!OK', 'BAD'))
            e_extra.insert(0, T(s, m, '*', ts))
            for ee in SA['guards']:
                if specified_only_in(SA, ee) == [target]:
                    e_extra.append(dict(T(ts, SA['sym'][ee], 'OK', 'BAD'),
                                        unless_violated=f"SA-{SA['guards'][ee][2]}.r"))
            wit[f"{m} in {s}"] = ([f"{SA['sym'][ee]}/!OK (required in {s})" for ee in required(SA, s)] +
                                  [f"{SA['sym'][ee]}/OK (specified only in {target}; confounded by SA-{SA['guards'][ee][2]}.r)"
                                   for ee in SA['guards'] if specified_only_in(SA, ee) == [target]])
    # de-duplicate transitions preserving order
    seen, dedup = set(), []
    for t in e_extra:
        k = tuple(sorted(t.items()))
        if k not in seen:
            seen.add(k); dedup.append(t)
    e_ltl = ' ∧ '.join(f"G((@{s} ∧ ({' ∨ '.join(m for m, b in mutants if b)})) → X(¬witness_{s} W leave_{s}))"
                       for s in SA['states'] if f"{s}~" in states_extra)
    return {
        'id': id_, 'title': title, 'class': cls, 'machine': 'sa_lifecycle', 'spec_ref': refs,
        'supersedes': supersedes, 'batches': batches, 'nl': nl_r + nl_extra,
        'variants': {
            'r': {'title': 'reporting', 'nl': f"The mutated command is answered {expected or 'anything but OK'}.",
                  'ltl': r_ltl,
                  'dfa': {'alphabet': {'inputs': [m for m, _ in mutants], 'requires': [m for m, _ in mutants]},
                          'states': ['q0', 'BAD'],
                          'initial': 'q0', 'bad': 'BAD',
                          'transitions': [T('q0', i, o, 'BAD') for i, o in r_rules]},
                  'ltsmin': ltsmin([must_output(i, o) for i, o in r_rules])},
            'e': {'title': 'effect',
                  'nl': ("The mutated command has no effect on the SA lifecycle: the tracker keeps the "
                         "state it had and flags a witness of the base command having taken effect "
                         "(same witness kinds and confounding rule as the SA-G*.e properties)."),
                  'witnesses': wit, 'ltl': e_ltl,
                  'dfa': dfa(SA, dedup, states_extra=states_extra, alphabet_extra=[m for m, b in mutants if b],
                             requires=[m for m, b in mutants if b]),
                  'ltsmin': ltsmin([c for m, _ in mutants for c in no_effect(m)])},
        },
        'ltl_macros': ltl_macros(SA),
    }

props.append(ep_family('EP-1', 'EP command under an invalid carrier MAC is rejected and has no effect', 'BOTH',
    ['355.1-B-1 §4.3.1.1 (EP PDUs travel over an authenticated channel)', '355.0-B-2 §3.3.3'],
    ['A0', 'A2', 'B1', 'C1'],
    "An EP command PDU whose carrier frame fails MAC verification is answered AUTH_FAILED and the "
    "command inside it is never executed.",
    'AUTH_FAILED',
    [('START_SA_BADMAC(SPI_1)', 'START'), ('REKEY_SA_BADMAC(SPI_1, KEY_A)', 'REKEY'),
     ('PING_BADMAC', None), ('OTAR_BADMAC(KEY_A)', None)],
    ['SEC1'],
    " (OTAR_BADMAC's effect on the key lifecycle is not tracked here: no key witness in A0.)"))
props.append(ep_family('EP-2', 'EP command under a replayed / out-of-window carrier ARSN is rejected and has no effect', 'BOTH',
    ['355.0-B-2 §2.4', '355.1-B-1 §4.2.2.5.2'], ['A0', 'A2'],
    "The carrier frame of an EP command is itself subject to anti-replay: a stale or future ARSN is "
    "answered ANTIREPLAY_FAIL and the command is not executed.",
    'ANTIREPLAY_FAIL',
    [('START_SA_STALEARSN(SPI_1)', 'START'), ('START_SA_FUTUREARSN(SPI_1)', 'START')],
    ['SEC3', 'SEC4']))
props.append(ep_family('EP-3', 'malformed or undefined EP PDUs are not executed', 'SEC',
    ['355.1-B-1 §5.3.1.2 (ambiguity a_unknown_pid)', '355.1-B-1 §5.3.2 (PDU format)'], ['A0', 'A3', 'C1'],
    "A PDU with an unassigned Procedure Identification, a wrong Service Group, or a length field "
    "inconsistent with its data is not executed. The standard does not say how it is rejected "
    "(MALFORMED or ERROR are both fine), only (by the rationale) that it must not act. "
    "START_SA_LENBYTES is deliberately excluded: it is the a_length_unit ambiguity, not a malformation.",
    None,
    [('EP_UNDEFINED_PID(SPI_1)', 'START'), ('EP_WRONG_SG(SPI_1)', 'START'),
     ('START_SA_TRUNC(SPI_1)', 'START'), ('START_SA_LENMISMATCH(SPI_1)', 'START'),
     ('START_SA_ZEROLEN(SPI_1)', 'START'), ('EP_UNDEFINED_PID_MC', None)],
    ['SEC8']))

# ---------------------------------------------------------------- gaps found by the 2026-10-21 differential
# Both were divergences between implementations that no property judged; the spec decides them.
ARSN_SET = ['SET_ARSN(SPI_1)', 'SET_ARSNW(SPI_1)']
props.append({
    'id': 'SA-G7', 'title': 'SET_ARSN / SET_ARSNW only on an existing SA', 'class': 'SEC',
    'machine': 'sa_lifecycle', 'guard': 'g_set_arsn_sa_exists',
    'spec_ref': ['355.1-B-1 §3.3.3.7.3.2 b) 1) and §3.3.3.8.3.2 b) 1) (input: "SPI of an existing Security Association")'],
    'supersedes': ['G7 (existence half; the service-type half has no symbol)'], 'batches': ['A0'],
    'nl': ("Set ARSN and Set ARSN Window take the SPI of an existing SA. In Null (no SA, e.g. after "
           "DELETE_SA) neither is answered OK. The standard does not say how a missing SA is reported, "
           "so any non-OK answer satisfies the property."),
    'ltl': 'G(@Null → ¬((' + ' ∨ '.join(ARSN_SET) + ') ∧ OK))', 'ltl_macros': ltl_macros(SA),
    'dfa': dfa(SA, [T('Null', sym, 'OK', 'BAD') for sym in ARSN_SET], alphabet_extra=ARSN_SET,
               requires=ARSN_SET),
    'ltsmin': ltsmin([C({'sa_lifecycle': 'Null'}, sym, {'output': '!OK'}) for sym in ARSN_SET]),
})
RESERVED = ['CREATE_SA(SPI_MIN)', 'REKEY_SA(SPI_MIN, KEY_A)', 'START_SA(SPI_MIN)', 'STOP_SA(SPI_MIN)',
            'EXPIRE_SA(SPI_MIN)', 'DELETE_SA(SPI_MIN)', 'SET_ARSN(SPI_MIN)', 'SET_ARSNW(SPI_MIN)']
props.append(const('EP-4', 'SA management directives naming a reserved SPI are not executed', 'SEC',
    ['355.0-B-2 §4.1.1.2.3 (SPI 0 and 65535 "are reserved by CCSDS for future use")',
     '355.1-B-1 §4.3.1.2 (the reserved SPIs may carry EP PDUs; they are not SAs managed by EP directives)'],
    ['A4'],
    "No SA management directive naming a reserved SPI is answered OK: creating, keying, starting, "
    "stopping, expiring, deleting or setting the ARSN (window) of SPI 0. Valid only where the adapter "
    "binds SPI_MIN to SPI 0 (CryptoLib; the 65535 edge has no symbol of its own there, SPI_MAX is the "
    "last table slot).",
    [(sym, 'OK') for sym in RESERVED], 'G(¬((' + ' ∨ '.join(RESERVED) + ') ∧ OK))'))

# ---------------------------------------------------------------- M&C (C0)
mc = ['PING', 'LOG_STATUS', 'DUMP_LOG', 'ERASE_LOG', 'SELF_TEST', 'ALARM_RESET']
props.append(const('MC-1', 'monitoring & control directives always succeed', 'COMP',
    ['355.1-B-1 §3.4.3.1–6 (no preconditions, g_mc_none)'], ['C0'],
    "Ping, Log Status, Dump Log, Erase Log, Self-Test and Alarm Flag Reset have no preconditions and "
    "are answered OK in every state. Open point from properties.md: whether this also holds while the "
    "Alarm Flag is set is what the reference FSM leaves unclear; this property says yes (the standard "
    "states no precondition). L2 restated as per-step safety.",
    [(m, '!OK') for m in mc], 'G((' + ' ∨ '.join(mc) + ') → OK)', ['L2']))

# ---------------------------------------------------------------- frame types (2026-10-21)
# The data-plane properties are re-run per frame type (AUTOSDLS_FRAME=tc|tm|aos, one model per
# value); formulas and DFAs are the same on every type. What changes is the class: the Bad SA Flag
# (355.1-B-1 §4.2.2.5.4.2), the only text requiring an Operational SA and an Active key, covers
# received TC/AOS/USLP frames, so on TM receive DP-4 is a security expectation the spec does not
# state (spec-ir a_dp_state_check_tm; the TM half of CVE-2025-46673).
DP_ALL = {'TC': 'BOTH', 'TM': 'BOTH', 'AOS': 'BOTH'}
FRAME_TYPES = {
    'DP-0': {'TC': 'COMP', 'TM': 'COMP', 'AOS': 'COMP'},
    'DP-1': DP_ALL, 'DP-2': DP_ALL, 'DP-3': DP_ALL,
    'DP-4': {'TC': 'BOTH', 'TM': 'SEC', 'AOS': 'BOTH'},
}
for p in props:
    if p['id'] in FRAME_TYPES:
        p['frame_types'] = dict(FRAME_TYPES[p['id']])

# ---------------------------------------------------------------- write
paths = [dump(p) for p in props]
n_mon = sum(len(p['variants']) if 'variants' in p else 1 for p in props)
print(f"{len(props)} properties, {n_mon} monitors ->", OUT)
for p in props:
    v = ','.join(p['variants']) if 'variants' in p else '-'
    print(f"  {p['id']:10} {p['class']:5} {v:4} {p['title']}")
