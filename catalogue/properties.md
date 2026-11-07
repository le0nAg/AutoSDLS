# Candidate correctness properties - CCSDS SDLS / SDLS-EP

Projected from `catalogue/spec-ir.json` + the Green Books (350.11-G-1, 350.5-G-2).
Every property is anchored to a spec reference - an unanchored property generates findings
nobody can act on. These are **candidates**: the intent is to hand this list to CryptoLib
developers / CYSAT / the ocaml-sdls author for review before committing to a formalism
(the formalism question - LTL vs DFA-intersection - is settled in `notes/tracker-dfas.md`: tracker DFAs, with the LTL kept alongside).

> **Status (2026-09-15): superseded as the executable form.** This file remains the design
> rationale - spec anchors, the `COMP/SEC/BOTH` argument, the reviewer notes. The checkable
> catalogue is `catalogue/properties/*.yaml` (index and id mapping in
> `catalogue/properties/README.md`; formalism in `notes/tracker-dfas.md`). Two things changed
> on the way: (1) every state-predicate property (`pre-state == Keyed`) became a *tracker DFA*
> over `I ∪ O`, because a black box never announces its state; (2) every guard property was
> split into a `.r` (reporting: never answered `OK`) and a `.e` (effect: no lifecycle change)
> variant, because `a_precondition_violation` makes "OK and no-op" compliant and "OK and
> applied" a vulnerability, and one property cannot tell them apart. Liveness (L1) and the
> structural / equivalence checks (S1–S4, E1) are *not* BBC properties (safety only, per
> Pellen et al. 2026) and stay final-model checks.

Notation: `[]` = always (globally), `<>` = eventually, `->` = implies, `W` = weak until.
"State" is a learned-model state after alignment; "output" is a symbol from the output alphabet.

## What a violation means - the `Class` column

Compliance checking is only ever as strong as the specification: a spec-vs-implementation
diff (`reference-fsm.dot`) cannot flag behaviour the Blue Books never forbid. So each property
below is classified by *which oracle decides it*, and therefore by what a violation is:

| Class | Decided by | A violation is |
|---|---|---|
| `COMP` | the spec forbids it outright | non-conformance to 355.0-B-2 / 355.1-B-1 |
| `SEC` | the spec is silent, or the property comes from the threat model | a vulnerability, **not** non-conformance |
| `BOTH` | the spec forbids it *and* it is exploitable | both, and the strongest kind of finding |

The `SEC` rows are exactly the properties an FSM diff against the reference model
structurally cannot decide - they are the reason the toolchain needs a property checker and
not only a bisimulation check. Classification is anchored to the IR, not to judgement: a
property whose guard appears in the `gaps` entry `unspecified_violation_behaviour`, or whose
spec ref resolves to an `ambiguities` entry, cannot be `COMP`.

## A. Structural (from the reference FSM) - cheap, generic

| id | Property | Class | Spec ref |
|---|---|---|---|
| S1 | No reachable state has zero outgoing transitions (no deadlock / sink except the defined post-fatal sink). | `COMP` | 355.1-B-1 figs 2-1, 2-2 |
| S2 | Every reference state is reachable from the initial state (`Null (No SA)` / `Pre-Activation`). | `COMP` | 355.1-B-1 figs 2-1, 2-2 |
| S3 | An SA that entered `Operational` can return to `Keyed` (`STOP_SA`), then `Unkeyed` (`EXPIRE_SA`), then `Null` (`DELETE_SA`) - every entry admits an exit. | `COMP` | 355.1-B-1 §3.3.3.2/4/6 |
| S4 | Key lifecycle is monotone: once a key is `Destroyed` it never re-enters `Active`/`Deactivated`/`Pre-Activation` (no record retained). | `BOTH` | 355.1-B-1 §3.2.3.4.1 |

S4 is `BOTH`, not `COMP`: "no record retained" is a `shall`, *and* key resurrection is a
vulnerability. The `no_outgoing_transition` gap on `s_destroyed` already says a learned
re-entry to `Pre-Activation` via OTAR-into-a-destroyed-slot must not be waved through as
conformant without analysis.

## B. Guard properties (from the IR - the guarded transition never fires when the guard is false)

These are the highest-value: they are exactly what the `guard_violation` batches test, and
what the current AALpy model already appears to violate (`REKEY_SA/OK` in every state).

**All of section B is `SEC`, none of it is `COMP`.** The IR ambiguity
`a_precondition_violation` records that 355.1-B-1 states preconditions for every
SA/key-management procedure but never states what the Recipient does when one arrives
violated - "verify that …" with no else-branch - and the `unspecified_violation_behaviour`
gap confirms `violation_behaviour: null` for every guard below. An implementation that takes
the third reading ("apply the transition anyway, guard not enforced") is therefore **not
non-compliant**. It is still a vulnerability: `START_SA` from `Unkeyed` yields an Operational
SA with no key, `REKEY_SA` while Operational swaps the key under live traffic.

| id | Property | Class | Spec ref | Probed by |
|---|---|---|---|---|
| G1 | `[] (START_SA taken /\ output OK -> pre-state == Keyed)` | `SEC` | 355.1-B-1 §3.3.3.1.2 | `START_SA(SPI_1)` from Unkeyed/Operational/Null |
| G2 | `[] (STOP_SA /\ OK -> pre-state == Operational)` | `SEC` | §3.3.3.2.2 | `STOP_SA(SPI_1)` from Keyed/Unkeyed |
| G3 | `[] (REKEY_SA /\ OK -> pre-state == Unkeyed /\ new key state == Active)` | `SEC` | §3.3.3.3.2 | `REKEY_SA(SPI_1, KEY_B)`, `REKEY_SA` from Keyed/Operational |
| G4 | `[] (EXPIRE_SA /\ OK -> pre-state == Keyed)` | `SEC` | §3.3.3.4.2 | `EXPIRE_SA(SPI_1)` from Unkeyed/Operational |
| G5 | `[] (CREATE_SA /\ OK -> SA did not exist)` | `SEC` | §3.3.3.5.2 | `CREATE_SA(SPI_1)` repeated |
| G6 | `[] (DELETE_SA /\ OK -> pre-state == Unkeyed)` | `SEC` | §3.3.3.6.2 | `DELETE_SA(SPI_1)` from Keyed/Operational |
| G7 | `[] ((SET_ARSN \/ SET_ARSNW) /\ OK -> SA service type in {Authentication, Authenticated Encryption})` | `SEC` | §3.3.3.7.2, §3.3.3.8.2 | `SET_ARSN` on an encryption-only SA |
| G8 | `[] (ACTIVATE_KEY /\ OK -> key pre-state == Pre-Activation)` | `SEC` | §3.2.3.2.2 | `ACTIVATE_KEY(KEY_A)` from Active/Deactivated/Destroyed |
| G9 | `[] (DEACTIVATE_KEY /\ OK -> key pre-state == Active)` | `SEC` | §3.2.3.3.2 | ditto |
| G10 | `[] (DESTROY_KEY /\ OK -> key pre-state == Deactivated)` | `SEC` | §3.2.3.4.2 | `DESTROY_KEY(KEY_A)` from Active |

**Coverage gap.** Two guards carry `violation_behaviour: null` but no property above covers
them: `g_otar_master_key` (§3.2.3.1.2) and `g_key_verification` (§3.2.3.5.2). Add G11/G12 if
OTAR and Key Verify stay in the alphabet.

## C. Security properties (from the threat model / rationale)

Mostly `BOTH`: these *are* spec-anchored - the three `g_process_security_*` guards are the
only guards in the IR with an explicit `violation_behaviour` - and violating them is
exploitable. The two exceptions are called out below.

| id | Property | Class | Spec ref |
|---|---|---|---|
| SEC1 | `[] (carrier frame MAC invalid -> no SA/key state change)` - a `*_BADMAC` EP command never takes effect. | `BOTH` | 355.1-B-1 §4.3.1.1; 355.0-B-2 §3.3.3 |
| SEC2 | `[] (ProcessSecurity, MAC invalid -> Verification Status = failure /\ no decryption /\ no ARSN advance)` | `BOTH` | 355.0-B-2 §3.3.3.2–3 |
| SEC3 | `[] (replayed sequence number -> frame discarded /\ ARSN and window unchanged)` | `BOTH` | 355.0-B-2 §2.4 |
| SEC11 | `[] (frame accepted -> its (key material, sequence number) pair is not re-accepted: a captured frame is never re-accepted after SA re-initialisation without a key change)` - the anti-replay service goal across Rekey SA / Delete+Create resets that restart the ARSN under an unchanged key (executable: `DP-6`, added 2026-10-26) | `SEC` | 355.0-B-2 §2.4 (service goal); 355.1-B-1 is silent on same-key reuse - open spec question |
| SEC12 | `[] (ApplySecurity emitted a secured frame -> no later emission under the same key material reuses its nonce: the AEAD nonce sequence never restarts within one key epoch)` - the GCM confidentiality goal across the same Rekey SA / Delete+Create resets that restart the anchor under an unchanged key; two emissions at one (key, nonce) pair hand a passive recorder `P_old xor P_new` (executable: `DP-7`, added 2026-10-28) | `SEC` | NIST SP 800-38D §8 via 355.0-B-2 §4; 355.1-B-1 is silent on cross-epoch nonce history - open spec question |
| SEC4 | `[] (sequence number outside window -> frame discarded)` | `BOTH` | 355.0-B-2 §2.4; 355.1-B-1 §4.2.2.5.2 |
| SEC5 | `[] (SPI points to a non-Operational SA, or an Operational SA whose key is not Active -> Bad SA Flag set /\ frame not processed)` | `BOTH` | 355.1-B-1 §4.2.2.5.4.2 |
| SEC6 | `[] (Alarm Flag set -> Alarm Flag stays set W ALARM_RESET)` - the alarm is persistent, not per-frame. | `BOTH` | 355.1-B-1 §4.2.2.4.7 |
| SEC7 | `[] (EP command over an unprotected channel -> rejected)` - EP command PDUs are only accepted over an authenticated / authenticated-encrypted channel. | `SEC` | 355.1-B-1 §4.3.1.1 |
| SEC8 | `[] (undefined Procedure Identification -> no state change)` - an unknown PID is at most skipped, never acted on. (Ambiguity `a_unknown_pid`: this is the rationale's intent, not a `shall`.) | `SEC` | 355.1-B-1 §5.3.1.2 |
| SEC9 | `[] (ProcessSecurity on a received TC/AOS frame -> FSR describes it: MAC invalid -> bad_mac; ARSN outside window -> bad_sn; SA not verified, not Operational or key not Active -> bad_sa; last_spi = its SPI)` (added 2026-10-21). Needs the FSR read through OBSERVE (`fsr_*` fields, alphabet.txt "FSR OBSERVATION"), so it is a readout property, not a tracker DFA; candidate executable form DP-5. | `BOTH` | 355.1-B-1 §4.2.2.5, §4.2.2.6 |
| SEC10 | `[] (frame whose SPI names an SA not bound to the frame GVCID -> rejected)` (added 2026-10-21; symbol `PROC_SPI_OTHER_GVCID`, batch D7). | `BOTH` | 355.0-B-2 §4.2.4.3 a), b) |

**Frame types (2026-10-21).** The data-plane properties are evaluated per frame type
(`AUTOSDLS_FRAME=tc|tm|aos`, one model each). SEC5 / DP-4 is `BOTH` on TC and AOS but `SEC` on
TM: its only anchor, the Bad SA Flag, covers received TC/AOS/USLP frames, and 355.0-B-2 has no SA
states (spec-ir `a_dp_state_check_tm`). That is the class of the TM half of CVE-2025-46673. The
generated DP files carry this as `frame_types: {TC, TM, AOS}` (scripts/gen-properties.py).
SEC9 reads the FSR, which is defined for received TC/AOS frames only.

SEC7 is `SEC`, not `BOTH` - the correction is worth keeping. `c_transport_protection`
(§4.3.1.1) reads "All EP Service Command PDUs **shall only be transmitted** over an SDLS
channel protected by authentication or authenticated encryption": a requirement on the
*Initiator's transmission*, not on the Recipient's handling. The spec never says the
Recipient must reject an unprotected EP command. An implementation that accepts one is
compliant with §4.3.1.1 as written and trivially exploitable.

SEC6's IR anchor is `v_alarm_flag` (`persistent: true`, `reset_by: e_alarm_flag_reset`),
provenance §4.2.2.4 (FSR bit 4) - the property's own ref (§4.2.2.4.7) is one level deeper;
confirm against the Blue Book before citing either in the thesis.

## D. Liveness / interop

| id | Property | Class | Spec ref |
|---|---|---|---|
| L1 | `[] (START_SA -> <> (STOP_SA \/ EXPIRE_SA))` - an SA put into use can always be taken out of use. (This is the README's example property, restated with a spec anchor.) | `COMP` | 355.1-B-1 §3.3.3.2, §3.3.3.4 |
| L2 | `[] (PING -> <> Ping Reply)` - the Recipient Security Function is responsive. | `COMP` | 355.1-B-1 §3.4.3.1 |

## E. Threat-model properties - no spec anchor by construction

Section E is `SEC` only. These do not come from the Blue Books and must not be given a spec
ref; the whole point is that the standard neither mandates nor forbids them. This is the
section a future threat-modelling pass (STAF-on-SDLS, per `notes/aal-test-catalogue.txt` #6)
would extend.

| id | Property | Class | Derived from |
|---|---|---|---|
| E1 | No probing sender can distinguish `ProcessSecurity` failure causes: the responses to `PROC_BAD_MAC`, an out-of-window sequence number, and `PROC_BAD_SPI` must be observationally equivalent. | `SEC` | oracle / information-leak threat |
| E2 | A rejected command leaves **every** managed variable unchanged - ARSN, sequence-number window, key state, SA state. The `a_precondition_violation` readings "reject with an error" and "silently ignore" must be indistinguishable in effect, differing only in the returned status. | `SEC` | `a_precondition_violation` |
| E3 | *(named gap, narrowed 2026-10-21)* Composed TC/TM/AOS + SDLS behaviour. Single frame types are now covered: the data plane is re-run per frame type (`AUTOSDLS_FRAME`), DP-0..DP-4 carry `frame_types`, and batch D7 probes the TM/AOS-only fields. Still open: behaviour across frame types in one trace (frame-type confusion, counters shared between uplink and return link, the FSR about uplink frames observed on the downlink), future batch DX (alphabet.txt) and spec-ir gap `out_of_scope_composition`. | `SEC` | composition |

E1 is the clearest case of a property no conformance relation can ever entail: the spec
*mandates* the distinguishing signals - Bad MAC, Bad Sequence Number and Bad SA are three
separate FSR bits (§4.2.2.5.2/3/4) - and the current output alphabet faithfully separates
them into `AUTH_FAILED`, `ANTIREPLAY_FAIL` and `BAD_SPI`. A model that keeps them apart is
maximally compliant and hands an attacker an oracle for probing SA state and window position.
Note also that E1 is not a trace property, so it is not an LTL formula: check it as
observational equivalence over the learned model's states, the way #5 (equivalence checking)
does, not through NuSMV.

## Notes for the reviewer

- **G1–G10 are still the ones to prioritise, but for the opposite reason to the one first
  written here.** They are high-value because the behaviour is *unspecified* - no
  implementation can be held to them by the standard, so every implementation decides for
  itself and the decisions diverge. That also makes them the best candidates for the
  differential mode (CryptoLib vs ocaml-sdls, migration phase 6): where the spec is silent,
  disagreement between two compliant implementations is the finding. The current AALpy model
  already appears to break several (`REKEY_SA` accepted everywhere; `START_SA/OK`,
  `EXPIRE_SA/OK` self-loops in the Unkeyed-equivalent state).
- SEC1/SEC2/SEC7 depend on the harness actually routing EP commands over the carrier SA with a
  real MAC. Since 2026-09-16 the CryptoLib harness does (`AUTOSDLS_CARRIER=auth`, the default:
  an authentication-only SA on SPI 63 whose frames CryptoLib's own ApplySecurity mints, then the
  harness corrupts - EP-1/EP-2 are live); `clear` keeps the prototype's plaintext SPI 0.
  SEC7 (EP command over an unprotected
  channel) still has no symbol; a `_CLEAR` variant of START_SA on SPI 0 is the obvious next probe.
- If the formalism is DFA-intersection (SMBugFinder), each `Gn`/`SECn` becomes a small DFA bug
  pattern; if LTL, each becomes a formula checked with NuSMV/nuXmv or in the LearnLib/AutomataLib
  learning loop. LTL for L1 (`always eventually`) is fine; SEC5 (multi-condition, cross-machine)
  is the kind of property that timed out NuSMV for DTLS - likely a DFA pattern instead. E1 is
  not expressible as either (see above).
- **L2 is stronger than the reference FSM draws it.** `reference-fsm.dot` puts the M&C
  self-loop (`PING|LOG_STATUS|DUMP_LOG|ERASE_LOG|SELF_TEST / OK`) only on `Alarm clear`, with
  no counterpart on `Alarm set`. L2 as written ("always … eventually") also covers the alarmed
  state. Either the reference is using a drawing shorthand for both `mc_alarm` states, or L2
  should be scoped to `Alarm clear`. Decide before the FSM diff runs, or a learned model in
  which `PING` fails under alarm produces an ambiguous verdict.
- **Off-by-one in the generated artefacts.** `spec-ir.json`'s `unspecified_violation_behaviour`
  gap description says "All 15 guards" but lists 14 elements, and `FSM_REPORT.md` repeats
  "all 15". The IR itself has exactly **14** guards with `violation_behaviour: null` (the
  three `g_process_security_*` guards have explicit behaviour, and four `*_none` guards are
  `n/a`). Fix at the generator, not by hand-editing the IR.

## Results - full alphabet, 2026-09-16 (P5)

TTT, black-box checking on every hypothesis (`--schedule per_hypothesis`), all
witnesses confirmed on the SUT. W-method(6) for the small batches, random-Wp (bound 5000) where
the SA × key product is in play. The catalogue was corrected twice during these runs (forbidden
successes desynchronise the SA trackers; SA trackers are scoped by KEY_A's state - see
`notes/tracker-dfas.md §6`); the tables are from the corrected catalogue.

### CryptoLib (`learned-automata/cryptolib/`, `AUTOSDLS_CARRIER=auth`, `AUTOSDLS_RESET=reinit`)

| batch | states | resets | violated monitors |
|---|---|---|---|
| core / A0 | 3 / 4 | 1541 / 6281 | EQUIVALENT to the P3 gate models under both carriers |
| A0+A1 | 5 | 3410 | SA-G1/G3/G4/G5.r, SA-G5.e (the A0 set) + **XM-1** |
| B | 4 | 6383 | none - the key lifecycle as drawn; OTAR overwrites any slot (not a property) |
| A0+C | 4 | 5167 | A0 set + **EP-3.r** (`EP_UNDEFINED_PID_MC/OK`); every M&C directive state-local |
| A0+A3 | 4 | 32808 | A0 set + **EP-3.r, EP-3.e** |
| A0+A2 | 4 | 20656 | A0 set only - EP-1 and EP-2 (both variants) **hold**: bad carrier MAC and stale/future ARSN are rejected and have no effect |
| A0+B | 16 | 6311 | A0 set + **XM-2** |
| full | 17 | 8400 | the union: SA-G1/G3/G4/G5.r, SA-G5.e, XM-1, XM-2, EP-3.r, EP-3.e |

New findings beyond the P4 A0 set, with their first witnesses:

- **XM-1** - `REKEY_SA(SPI_1, KEY_B)/OK`, `REKEY_SA(SPI_1, KEY_UNKNOWN)/OK`: an SA is bound to a
  PreActivation key and to a key id outside the ring (`sa_rekey` copies the id, nothing checks it).
- **XM-2** - `DEACTIVATE_KEY(KEY_A)/OK · REKEY_SA(SPI_1, KEY_A)/OK`: rekeying with a Deactivated
  key succeeds; the key state is only consulted on the data plane (`Crypto_TC_Get_Keys`).
- **EP-3.r** - `EP_UNDEFINED_PID(SPI_1)/OK`, likewise `EP_WRONG_SG`, `EP_UNDEFINED_PID_MC`,
  `START_SA_TRUNC/LENMISMATCH/ZEROLEN`: every malformed or undefined EP PDU is answered OK
  (the `TC_SDLS_EP_VCID` branch has no length check; unknown SG/PID fall through with status 0).
- **EP-3.e** - `REKEY_SA(SPI_1, KEY_A)/OK · START_SA_LENMISMATCH(SPI_1)/OK · STOP_SA(SPI_1)/OK`:
  a Start SA whose length field disagrees with its data is *executed* (STOP succeeding is
  specified only in Operational). The vulnerability-class member of the EP-3 family.
- Observed but not a catalogue property: `CREATE_SA(SPI_UNBOUND)/OK` (no bounds error on
  create); `OTAR_BADTLV` yields `-21`, never `-65`, because `CRYPTO_LIB_ERR_OTAR_BAD_TLV_LENGTH`
  cannot fire with the integer arithmetic of `Crypto_Key_OTAR`; OTAR onto an Active key
  silently replaces it and leaves it PreActivation.
