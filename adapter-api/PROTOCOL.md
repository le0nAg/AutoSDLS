# AutoSDLS Adapter Protocol — version 1

**Status:** normative. This file *is* the contract between AutoSDLS and any adapter. An adapter
that implements this document is a compliant adapter, regardless of language, licence or where it
runs. Nothing else in this repository needs to be linked, imported or read to write one.

The rationale for a process boundary rather than a plugin API is in `notes/architecture.md §4.4`:
ownership transfer, licence isolation, language independence.

---

## 1. Transport

- The adapter is a **process**. AutoSDLS starts it with the `command` given in `adapter.yaml`
  and talks to it over **stdin/stdout**. `stderr` is a free diagnostic channel and is never parsed.
- One request per line on stdin, **exactly one** response line on stdout per request.
- Lines are ASCII, `\n`-terminated, no `\r`. Tokens are separated by single spaces.
- **The adapter must flush stdout after every response.** A buffered harness is
  indistinguishable from a hung SUT.
- **Nothing but responses may reach stdout.** If the SUT prints diagnostics to stdout, the
  harness must redirect them (e.g. `dup` the original stdout for the protocol, then `dup2`
  stderr onto fd 1 — see `adapters/cryptolib/harness/main.c`).
- The process lives for a whole run (many queries). `RESET` separates queries; the process is
  not restarted between them.
- A typical `command` is a local binary or `docker run -i --rm <image>`; both are equivalent
  from the protocol's point of view.

## 2. Requests and responses

| Request | Response | Notes |
|---|---|---|
| `HELLO` | `AUTOSDLS <version> <name>` | First message of a session. `version` is the protocol version this adapter speaks (`1`). `name` is a single token. |
| `CAPS` | `CAPS <sym>...` | Space-separated list of abstract input symbols this adapter can execute (§3). May be empty. AutoSDLS only ever sends symbols from this list. |
| `RESET` | `OK` \| `FAIL <reason>` | Return the SUT to its fixed initial configuration. Must be **total** — see §4. |
| `STEP <sym>` | `STATUS <int> [<token>]` \| `REFUSED <reason>` | Execute one abstract input. `<int>` is the SUT's raw status code; the optional `<token>` is a human-readable name (e.g. the enum string). Mapping to the abstract output alphabet is done by AutoSDLS from `adapter.yaml`, not by the adapter. |
| `OBSERVE` | `FSR <k>=<v>...` \| `UNSUPPORTED` | Non-perturbing state readout (e.g. the Frame Security Report). Must not change SUT state. |
| `QUIT` | `BYE` | Release resources and exit 0. |

Any request the adapter does not recognise: respond `ERROR <reason>` and stay alive.

### Responses AutoSDLS derives itself

These are never sent by an adapter; they are how AutoSDLS interprets failures of the contract:

- **`NO_RESPONSE`** (sink): stdout closed, process died, or an unparseable line. The current
  query is marked dead and every further symbol in it maps to `NO_RESPONSE`. The next `RESET`
  restarts the process if needed.
- **`REFUSED`** is kept distinct from any SUT status: the adapter declined to execute (e.g. a
  self-destructive symbol on a reserved SPI). It is also sink-thereafter within the query.
  Refusal by the adapter is never reported as rejection by the SUT.

## 3. Symbols

Abstract input symbols come from the alphabet AutoSDLS was started with
(`catalogue/alphabet.json` or a plain `alphabet.yaml`). On the wire a symbol is written with all
whitespace removed:

```
START_SA(SPI_1)        REKEY_SA(SPI_1,KEY_A)        PROC_BAD_MAC        PING
```

An adapter parses the base name and the parenthesised, comma-separated parameters. Parameter
bindings (`SPI_1`, `KEY_A`, `GVCID_1`, …) are the adapter's to resolve to concrete values; the
binding chosen must be **fixed for the whole run** — a mapper that picks among several valid
values breaks the determinism the learner assumes.

## 4. Rules an adapter must respect

1. **RESET is total.** After `OK`, the SUT is in the same configuration as after the first
   `RESET` of the session — SA states, key states, counters, logs, alarm flags. A partial reset
   silently corrupts every following query; if it cannot be guaranteed, answer `FAIL`, which
   aborts the run. Never answer `OK` optimistically. (The one deliberate, opt-in relaxation is
   the robustness reset mode of §4.1.)
2. **STEP is deterministic.** The same sequence of symbols after a `RESET` yields the same
   sequence of statuses. If the SUT is not deterministic (timers, random IVs affecting status),
   the adapter must make it appear so (inject a fixed clock, pin counters) and document how.
3. **OBSERVE does not perturb.** It is a labelling oracle, never part of the alphabet.
4. **Refuse, do not execute, self-destructive symbols.** If executing a symbol would break the
   session (e.g. `STOP_SA` on the carrier SA), answer `REFUSED`.
5. **One response per request.** Never send unsolicited lines on stdout.
6. **Fail loudly.** A misbuilt SUT (e.g. CryptoLib without `CRYPTO_EPROC`) must surface as a
   status AutoSDLS can declare fatal in `adapter.yaml` (`fatal:`), not be silently absorbed.

### 4.1 Reset fidelity — `AUTOSDLS_RESET` (optional convention)

An adapter may offer two ways of honouring `RESET`, selected by the environment variable
`AUTOSDLS_RESET` of the harness process:

| value | reset | use |
|---|---|---|
| `reinit` (default, also for an unset, empty or unknown value) | **re-seeding**: tear the implementation down and bring it back up from its fixed seed image every query | the only mode that satisfies rule 1 for every alphabet; what every published model is learned with |
| `sequence` | **protocol-level navigation**: no re-seed; drive the implementation back to the baseline with ordinary protocol commands (e.g. `STOP_SA`, `EXPIRE_SA`, `DELETE_SA`, `CREATE_SA` on `SPI_1`, each a no-op when its guard fails), then verify the baseline readout and answer `FAIL` if it was not reached | opt-in **robustness mode** (`notes/detecting-resource-leaks.md`): implementation-process state that the protocol commands do not touch — table slots, key-ring entries, buffers, logs — persists across queries, so a command that fails to release a resource eventually changes an answer |

Rules of the convention:

- `reinit` stays the default. An adapter that implements only one mode ignores the variable.
- `sequence` is sound only for a batch whose whole baseline the navigation sequence restores (batch
  `A0` for the shipped adapters: keys, the M&C log and alarm flags are *not* restored). The adapter
  documents which batches that is, in its harness header and `adapter.yaml`.
- The harness prints the active policy on stderr at startup (`reset=reinit|sequence`), so a run's
  log says which fidelity it was learned with.
- In `sequence` mode the intended readouts are exactly the failures rule 1 forbids: a learner
  non-determinism (cache conflict) because the same query answers differently late in the run, or a
  `FAIL` on `RESET` because the baseline became unreachable. Both localise a resource-management
  defect: the conflict names the input and the two outputs it answered, and the learner log gives the
  counterexamples it was processing. No model or trace log is written for an aborted run, so the
  reproduction is a direct replay over the harness (repeat the named input across `sequence`
  resets until the answer flips). A `sequence` run that learns the same model as the `reinit` run
  is evidence that nothing leaks on that alphabet.
- The variable reaches the harness through the environment of `command:`. AutoSDLS inherits its own
  environment to a local binary, so `AUTOSDLS_RESET=sequence make learn name=<x> batches=A0` is enough;
  a docker `command:` passes it through with `"-e", "AUTOSDLS_RESET"` (name only: unset on the host
  means unset in the container, i.e. `reinit`).
- The conformance kit (§7) does not exercise `sequence`; it is a learning-time policy, not part of
  compliance.

Reference implementations: `adapters/cryptolib/harness/main.c` (`do_reset`) and the skeleton
`adapters/template/harness/main.c` (`sut_reset`).

## 5. `adapter.yaml`

Sits in the adapter directory next to the harness. Read only by AutoSDLS.

```yaml
name: cryptolib               # must match the HELLO name
protocol: 1
command: ["docker", "run", "-i", "--rm", "autosdls-adapter-cryptolib"]
outputs:                      # raw STATUS code -> abstract output symbol
  OK: [0]
  SA_INVALID_STATE: [-8, -57]
  KEY_INVALID_STATE: [-55, -59, -61]
  BAD_SPI: [-56, -60, -62]
  AUTH_FAILED: [-15, -21]
  ANTIREPLAY_FAIL: [-13, -23]
  SVC_TYPE_INVALID: [-51, -71]
  MALFORMED: [-22, -40, -64, -65, -73, -82]
default: ERROR                # any unmapped code
fatal: [-63]                  # codes that abort the run (e.g. EP_NOT_BUILT)
observe: fsr                  # fsr | none
initial:                      # optional: lifecycle state RESET leaves each tracked machine in
  sa_lifecycle: Unkeyed       #   (keys = the property catalogue's `machine` names)
  key_lifecycle: Active
readout:                      # optional (needs observe: fsr): which OBSERVE field names a machine's
  sa_lifecycle:               #   state, and how its raw value maps to the catalogue's state names
    field: sa_state
    values: {0: 'Null', 1: Unkeyed, 2: Keyed, 3: Operational}
  key_lifecycle:
    field: key_a
    values: {0: PreActivation, 1: Active, 2: Deactivated, 3: Destroyed}
state_readout: [sa_state, key_a]   # optional (needs observe: fsr): the OBSERVE fields that are the
                                   #   adapter's state observation for sound black-box checking
invariants:                     # optional (needs observe: fsr): typed sanity templates over OBSERVE
  - {id: MC-LOG-BOUND, template: bound, field: log_count, limit: 50}          # field <= limit
  - {id: MC-RS-CONSERVATION, template: conservation, fields: [rs, log_count], value: 50}
  - {id: MC-RS-MONOTONE, template: monotone, field: rs, direction: down}      # one way per query
  - {id: MC-PKTLEN-RESET, template: reset_equals, field: pkt_length}          # = first post-RESET
```

Every abstract output named under `outputs:` and `default:` must exist in the run's output
alphabet; AutoSDLS refuses to start otherwise. The table ships with every learned model (the
abstraction is part of the result).

`readout:` is the labelling oracle made explicit: `autosdls ltsmin` replays each learned state's
access sequence, sends `OBSERVE`, and labels the state with the machine states these fields name,
so the properties can be model-checked over state predicates without a tracker (the LTSmin
cross-check of `autosdls check`). Under `equivalence.sound_bbc` the same labelling runs on every
hypothesis, for the readout LTL step; otherwise it is never used during learning.

`state_readout:` is the adapter's state-equivalence claim for sound black-box checking
(`equivalence.sound_bbc`, Meijer & van de Pol 2019): two positions of a run with equal values on
these OBSERVE fields are the same implementation state as far as the alphabet's answers go. Leave
out fields that record history or carry a counter (FSR flags, the last frame's sequence number):
they never make a hypothesis wrong, but they make the closure fail or never terminate. Omitted =
every field. The core checks the claim against the learned model (a readout under two model states
is either turned into a counterexample or reported as a collision) but cannot prove it: the closure
is reported as `CLOSED`/`COLLISION`/`UNRESOLVED`/`UNOBSERVABLE` with `readout_sufficiency: UNPROVEN`,
`HOLDS` keeps the bounded tester's qualifier, and a hidden counter behind a constant readout closes
the model without making it right. A missing declared field makes the closure `UNOBSERVABLE`.

`invariants:` (added 2026-10-12) are the adapter's sanity claims about observable state, written
as typed templates rather than an expression language — like `outputs:`, they are part of the
published result and must stay data a reviewer can read. Four templates: `bound` (`field <=
limit` on every readout), `conservation` (two fields sum to a constant — the capacity contract
of a fixed-size structure), `monotone` (a field moves one way within a query; per-query previous,
so a RESET that restores is fine) and `reset_equals` (a field equals the first post-RESET value
this process observed — reset soundness). Under `schedule: per_query` the runtime monitor
evaluates them on one OBSERVE per step and one per RESET, and a tripped invariant is logged and
recorded in the run stats with the readout that broke it. A field absent or non-numeric on a
readout leaves its templates un-evaluated. These verdicts never enter the property catalogue's
findings: conformance stays in `catalogue/`, sanity here.

`initial:` is read by the property checker (`autosdls check`, `schedule: per_hypothesis`): the
tracker DFAs in `catalogue/properties/` start from the standard's initial states (`Null`,
`PreActivation`) unless the adapter declares that its SUT is pre-provisioned after `RESET`
(CryptoLib pre-loads the test SA `Unkeyed` with an `Active` key). A wrong declaration makes every
tracker desynchronise on the first query, so it is part of the published adapter, not a run flag.

## 6. Example session

```
-> HELLO
<- AUTOSDLS 1 cryptolib
-> CAPS
<- CAPS CREATE_SA(SPI_1) REKEY_SA(SPI_1,KEY_A) START_SA(SPI_1) STOP_SA(SPI_1) EXPIRE_SA(SPI_1) DELETE_SA(SPI_1)
-> RESET
<- OK
-> STEP REKEY_SA(SPI_1,KEY_A)
<- STATUS 0 CRYPTO_LIB_SUCCESS
-> STEP START_SA(SPI_1)
<- STATUS 0 CRYPTO_LIB_SUCCESS
-> STEP STOP_SA(SPI_CTRL)
<- REFUSED reserved carrier SPI
-> OBSERVE
<- FSR alarm=0 bad_mac=0 bad_sn=0 bad_sa=0 spi=1
-> RESET
<- OK
-> QUIT
<- BYE
```

## 7. Conformance

`autosdls adapter-check <adapter-dir>` runs the conformance kit against a harness: HELLO name
matches `adapter.yaml`, CAPS overlaps the alphabet (symbols outside it are listed, not failed),
RESET twice is `OK`, an unknown symbol yields `ERROR`/`REFUSED` and not a crash, every declared
symbol answers `STATUS`/`REFUSED`, OBSERVE agrees with `adapter.yaml`, QUIT exits 0. Passing it is the
definition of "compliant". `adapters/template/harness/fake-harness.sh` is the reference
implementation and passes it.

## 8. Versioning

Breaking changes bump `version` in `HELLO`. AutoSDLS refuses an adapter whose version it does not
speak. Additive changes (new optional requests) do not bump the version: an adapter may answer
`ERROR unknown request` to anything it does not implement.

**Future (not in v1):** `FRAME <hex>` — AutoSDLS builds the PDU bytes itself from a shared codec
and the adapter only passes bytes through. This would be added as an additional request, declared
via `CAPS`, never as a replacement for `STEP`.
