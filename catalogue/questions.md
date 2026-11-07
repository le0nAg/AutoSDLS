# Recipient-side security questions

These questions make the checked behavior explicit. Catalogue coverage is conditional on the selected alphabet, adapter capabilities, initial configuration, monitor premises and exploration budget. A monitor's `HOLDS` does not establish that a particular operational scenario completed.

## Coverage audit

| Question | Existing checks | Current status and remaining work |
| --- | --- | --- |
| Q01: can identical accepted frame bytes be accepted again? | AM-1; DP-2 checks repeated sequence numbers. | Executable Q01 scenario includes initial acceptance, exact replay, and fresh traffic afterward. |
| Q02: can stop/start make an accepted frame replayable? | AM-3. | Executable Q02 requires successful stop/start, no key change or counter rewind, and fresh traffic afterward. |
| Q03: after a complete usable rotation, can an old captured frame be accepted? | AM-6 / ATK-C05, batch Q03, D6 adapter probes. | Implemented as Q03a (previously accepted) and Q03b (withheld). Distinct stored material and usable new traffic are checked. This is one explicit rotation workflow, not all possible rotations. |
| Q04: can a deactivated key still protect accepted traffic? | DP-4 and AM-4. | Executable Q04 uses a withheld frame and a separate pre-deactivation control. Broader key bindings require corresponding adapter coverage. |
| Q05: after rejecting a forgery, does the intended next legitimate frame still work? | DP-1 and DP-0 individually. | Executable Q05 preserves the legitimate bytes before the forgery and compares a control without it. Covers one bad-MAC frame; no general recovery theorem. |
| Q06: can a rejected forged management command still change security state? | EP-1.e for selected SA effects. | Executable Q06 checks forged Start SA with a data-plane continuation and genuine-command control. OTAR/key-material effects remain uncovered. |
| Q07: can replaying the original protected management command execute it again? | EP-2.e for selected stale/future carrier probes. | Partial. Needs a separate exact EP-carrier capture/replay probe and an observable repeat-execution effect. D6 captures data frames, not EP carriers. |
| Q08: can traffic survive deletion/recreation of its SA? | AM-2 covers CREATE reinitialisation. | Opt-in Q08 diagnostic performs stop/expire/delete/create/rekey/start with the same key, then tests fresh traffic before the old capture. Requires a compatible Create profile and a stated policy against old-frame acceptance across recreation. Failed fresh traffic is inconclusive. New-key recreation is a separate scenario. |
| Q09: can changing one independently configured SA affect another? | No dedicated isolation monitor or independent second-SA data probes. | Deferred. Requires two valid SAs with separate keys, channels, captured frames and readouts; a control for SA B; mutations only to A; explicit treatment of shared stores/resources. Boundary-SPI probes are insufficient. |
| Q10: after rejected traffic stops, does legitimate service still work? | DP-0, MC-1, stress/readout infrastructure. | Executable bounded bad-MAC burst followed by the previously captured legitimate frame, PING and fresh traffic. Burst size is explicit; no reset/repair between workload and recovery probes. Other rejection types and recovery delays remain separate experiments. |

AM-* live outside the default property directory. The attack-campaign runner combines both directories. The scenario runner below executes prescribed traces directly and records whether their prerequisites actually complete; it does not learn a model or certify absence of attacks.

## Running the scenarios

From the repository root, using a newly built CryptoLib adapter:

```sh
AUTOSDLS_RESET_TOTAL=1 python3 scripts/question_scenarios.py \
  --adapter adapters/cryptolib \
  --out ../../Data/campaigns/cryptolib-questions-run \
  --questions Q01,Q02,Q03,Q04,Q05,Q06,Q10 --burst 64
```

The output directory must be new and outside the repository. Private-target evidence must use its permitted private location. Each scenario gets a fresh process, RESET, its own working directory, raw protocol messages, state readouts and stderr. File arguments relative to the repository are resolved before launch. The selected adapter command controls the executable and configuration; record its binary/image identity alongside the automatically saved source hashes and revision/diff.

The default burst is 16 frames; the command above explicitly selects 64. `--timeout` is the response timeout in seconds (default 15), not proof that the target can never recover. Missing capabilities are `NOT_SUPPORTED`; failed setup, missing capture, unknown errors, transport failures or an unverified rotation material change are `INCONCLUSIVE`. `EXPECTED_ON_TRACE` means all stated checks in that finite scenario completed. `VIOLATED` means a forbidden acceptance or a concrete bounded recovery check failed; root cause, attacker reachability and security impact still need validation. Exit codes are 0 (all expected), 1 (a violation observed), or 2 (incomplete/unsupported cases).

Q08 is opt-in. On CryptoLib, select `AUTOSDLS_CREATE_SA=mirror` through the adapter command/environment to declare the configured SA shape; even that does not guarantee its post-delete key bindings are usable. An unusable recreated SA is not successful replay prevention.

## Q03 contract

1. Deactivate KEY_A, upload baseline material through OTAR, activate, rekey/start, and confirm valid traffic.
2. Apply a frame and copy its bytes with `CAPTURE_FRAME`. Q03a delivers it once now; Q03b withholds it.
3. Stop/expire/deactivate; upload different material through `OTAR_ALT(KEY_A)`; activate, reset the receive counter, rekey/start.
4. Apply and accept fresh traffic under the new material.
5. Deliver the untouched capture with `PROC_CAPTURED`. Acceptance is the forbidden outcome.

`CAPTURE_FRAME` replaces the independent capture with the ordinary saved frame. Later applies replace only the ordinary saved frame. RESET clears both; an empty capture returns harness-level `NO_FRAME`, never a SUT rejection. CryptoLib OTAR uploads 32 bytes of 0x5A; OTAR_ALT uploads 32 bytes of 0xA6. This is deterministic test material, not production key generation.

The runner requires `OBSERVE key_a_material=1` after baseline OTAR and `=2` after OTAR_ALT. Without that readout it cannot establish this version of Q03 and reports inconclusive. Checking stored material matters because the adapter's ApplySecurity uses the SUT's own key store: a round trip alone could succeed with unchanged material. The adapter regression verifies both uploaded patterns and capture independence.

PING appears explicitly before key-state directives. This legitimate extra activity makes the tested CryptoLib workflow usable despite its reply-framing dependency in key updates; it does not hide or fix the separate failure of the sequence without PING. The full command history is retained.

AM-6 follows this strict workflow, with optional prior delivery and successful PINGs. Any other current-alphabet input, skipped step or failed prerequisite invalidates its interpretation. It checks acceptance after material replacement under the adapter's D6 contract; it does not consume OBSERVE or prove that upload effects match the contract. Use the scenario runner and adapter validation to establish those premises. Q03 does not test nonce uniqueness or confidentiality.

For a learning campaign, `python3 scripts/wp-campaign.py --adapter adapters/cryptolib --out ../../Data/campaigns/cryptolib-q03-learning --attacks ATK-C05` selects the dedicated Q03 alphabet and AM-6. A completed suite still needs its actual state bound and applicability assessed; a strict monitor that never reaches its last step cannot establish operational coverage.

## Maintaining the checks

The scenario definitions live in `scripts/question_scenarios.py`. After changing the Q03 sequence or extending the alphabet, run:

```sh
python3 scripts/gen-question-monitors.py
python3 scripts/check-attacks.py --write-index
python3 -m unittest discover -s scripts -p test_question_scenarios.py
make test
```

AM-6 is generated over the complete current alphabet so untracked management actions cannot silently preserve a stale premise. Ordinary lifecycle properties also track OTAR_ALT; edit their generator and run `make properties` when changing those transitions. The Java rotation tests exercise synthetic accepting/rejecting targets, every failed/skipped prerequisite, identical material, capture replacement and the fresh-traffic control. The Python tests cover inconclusive versus violated outcomes, missing capabilities, and successful status without the required material change.
