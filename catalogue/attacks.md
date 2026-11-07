# Attack catalogue — CCSDS SDLS / SDLS-EP

A property violation is not yet an attack. This file defines when it is one. The executable
form is `attacks/*.yaml` (index in `attacks/README.md`), validated by `scripts/check-attacks.py`
and run by `scripts/wp-campaign.py`.

The approach follows VeCIA (Anonymous 2026, PKCS#11; `$ACADEMIA_KNOWLEDGE_PATH/AAL-for-Cybersecurity/`):
fix a list of attack traces, each scoped to an attacker capability, an initial state and a reduced
alphabet, and learn a model whose completeness is bounded (Wp(N)) so that "attack absent" is a
claim with stated assumptions rather than "not observed". One deliberate difference: VeCIA's ground
truth is a reference *implementation* (openCryptoki). Ours is the **CCSDS specification**: the
spec-anchored monitors in `properties/` and `reference-fsm.json`. CryptoLib, ocaml-sdls and any
other SUT are implementations under test. None of them is the reference.

## Definition

An **attack** is a tuple ⟨attacker, goal, initial state, batches, witness⟩ such that:

1. every input of the witness has role `atk` or `env` for the attacker
   (`attacker-capabilities.yaml`), and at least one has role `atk`;
2. the witness drives a monitor listed by the attack to `BAD`, i.e. at least one step carries a
   **high (H) output**: the SUT answered `OK` to an input whose expected answer is a rejection,
   or a tracker shows the effect of such an input (`.e` monitors);
3. the witness is replayed on the SUT and reproduces (the BBC confirmation step).

Input roles:

| role | meaning |
|---|---|
| `atk` | the attacker produces it whenever it likes |
| `env` | legitimate ground activity (an honest operator, the sender's ApplySecurity). The attacker cannot produce it but may assume it happens. Chains are built from this. |
| `n/a` | outside the attacker's reach. A witness containing it is not an attack under this model. |

### Attacker models

- **A_link**: on the space link. Injects, corrupts, drops, delays and replays frames, and holds
  no key. A valid-MAC frame is within reach only if the legitimate sender produced it: captured
  and replayed, or withheld and delivered later. A frame the attacker would have to MAC itself
  (a malformed EP PDU under the authenticated carrier, a chosen payload) is out of reach.
- **A_op**: an authenticated EP operator or a compromised ground segment, holding the session
  and carrier keys. This is the SDLS counterpart of VeCIA's PKCS#11 PIN holder. A_op attacks
  break invariants the standard requires even of a legitimate sender: lifecycle guards, key
  states, PDU well-formedness.

The carrier policy changes the table. Under `AUTOSDLS_CARRIER=clear` every EP PDU is `atk` for
A_link. `check-attacks.py --carrier clear` applies the override in
`attacker-capabilities.yaml`.

### Goals

| goal | the attacker obtains |
|---|---|
| G-int | an unauthenticated, forged or malformed frame/command is accepted or has an effect |
| G-fresh | a stale (replayed, withheld) frame or command is accepted |
| G-key | a key is used, or an SA is keyed/started, outside the key or SA lifecycle |
| G-avail | a live SA or key is driven into a state the operator did not ask for or cannot leave |
| G-oracle | rejection causes are distinguishable (E1). Not a trace property: final-model check only |

### Kinds

- `single`: one goal, one monitor family.
- `chain`: an `env` or `A_op` step makes a later `atk` step succeed. This is the SDLS counterpart
  of PKCS#11's wrap-then-unwrap: two steps that are each harmless, combined into one attack.
  Chains are judged by their own monitors (`attacks/monitors/AM-*.yaml`, same format as
  `properties/`). They are kept out of `properties/` so that the property catalogue under
  publication review stays unchanged.

## Verdicts

| verdict | requires | wording in reports |
|---|---|---|
| `VIOLATED` | a reproduced witness (BBC) satisfying the definition | "attack reproduced" |
| `ABSENT≤N` | no witness, and the final model certified by `wpmethod` with `max_states = N` | "absent up to N states, assuming a deterministic, resettable SUT, the abstract alphabet, and a minimal SUT model of at most N states" (the `ReportGenerator` bound wording) |
| `NOT_OBSERVED` | no witness under `random-wp` / `random-walk` | never "absent": random testing gives no completeness bound |
| `NOT_CERTIFIED` | the Wp suite exceeded the campaign budget | as `NOT_OBSERVED`, plus the stabilised state count |
| `NOT_APPLICABLE` | the SUT's CAPS lack every `requires` input of the attack's monitors | none. Never a silent pass |
| `MODEL_ONLY` | a high path in the learned model (inputs restricted to `atk`/`env`) that no confirmed finding replayed | "candidate"; replay it before calling it an attack |

A monitor violation is not an attack unless its `BAD` step is a high output (clause 2). A witness
whose last step is a rejection with the wrong error code (e.g. `PROC_BAD_MAC/ERROR` where
`AUTH_FAILED` is specified) is a conformance finding: the frame was still rejected. It is reported
under the property, and the attack verdict comes from a separate search of the model for paths
whose `BAD` step answers `OK` (or, for an `.e` tracker, the effect it records). The property
checker keeps one shortest witness per monitor edge, so a wrong-code witness can hide an
acceptance path behind the same `!AUTH_FAILED` edge. The search avoids that by matching the
observed output, not the edge.

An `.e` witness also needs a cause. Its `BAD` step must depend on the prefix: dropping some
earlier step must change the final output on the model. A command that fails in every state
(e.g. a key directive that always answers `ERROR`) trips the tracker's "required success failed"
edge without anything in the witness causing it. Such a witness is `no_attacker_effect` and does
not count.

Wp's bound is not chosen in advance. It is measured: random-wp rounds with growing budgets run
until the hypothesis size n is stable for two rounds, then a single `wpmethod` round runs with
`N = n + k` (VeCIA §VII-A). LearnLib's Wp depth is `max(1, N − |H|)`, so a global
`max_states: 6` certifies nothing on a hypothesis that already has more than 6 states.

## Comparing two implementations (differential only)

The spec decides the verdicts. An implementation-vs-implementation comparison (CryptoLib vs
ocaml-sdls, or any private target) only reports discrepancies, and each discrepancy is then judged
against the spec. On total deterministic Mealy machines over the same inputs, trace inclusion is
equivalence. To get VeCIA's "overapproximates" relation, a step whose output is a rejection is
treated as **not taken**, and rejection codes are normalised to one value. Inclusion then reads
"every success the first SUT allows, the second allows too". Both models must be certified at
the same N on the same batches. Otherwise an inclusion result can come from one model being
incomplete.

## Scope

- **In:** state-machine attacks, i.e. sequences whose security effect is visible as outputs or
  lifecycle effects.
- **Out:** memory-corruption CVEs (most of `cryptolib-comparison/cryptolib-cves.json`). They are
  sanitizer findings with no state-machine witness. AAL reaches them only incidentally, through
  the harness's sanitizer.
- **CVE sources used here:**

  | CVE | attack |
  |---|---|
  | CVE-2025-46673 (SA selection) | `ATK-L04` |
  | CVE-2025-46672 / CVE-2025-46675 (OTAR) | `ATK-O07`, `ATK-C04` |
  | CVE-2025-46674 (key-verification oracle) | `ATK-O08` |
  | CVE-2026-79954 (GVCID downgrade) | `ATK-L09` |
  | CVE-2024-44911 (clear-mode bypass) | `ATK-L08` |

- A **private target** is run with the same catalogue. Its results live under
  `Data/private/`, never under `catalogue/` or `learned-automata/`.


## Operational questions

[Recipient-side questions](questions.md) maps Q01–Q10 to existing checks and remaining gaps.
Q03 is ATK-C05 / AM-6: a strict complete rotation with distinct material, an immutable capture,
and successful new-key traffic before the old-frame probe. `scripts/question_scenarios.py`
records finite scenario outcomes separately from learned-model verdicts, including failed
prerequisites and unsupported probes. Its bounded Q10 workload is a recovery experiment,
not an absence proof or a claim of permanent denial of service.
