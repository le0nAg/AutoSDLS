# Project Description
This repository is part of a project of formal verification of different CCSDS SDLS/EP (*) [1][2] implementations.

The goal is the one of providing a framework that is capable of giving a formal proof of the absence of spurious logical flows in any given SDLS/EP implementation.
Hereby the focus is at logical level of the code and not at the code by itself, aiming to identify flows that can be caused by coding errors such Buffer Overflows but not necessarly. The type of bugs that we are hunting are those that are related more with design implentations errors, that might come up by interpreting the specifications, rather than to the absence of security features (like memory protection) in a certain programming language.

The technique adopted takes Active Automata Learning (hereafter AAL) technique as first fondamental step.

## Active Automata Learning
AAL is a technique developed starting from Angluin's L* algorithm that allow to extract an automata representation of a certain system. It's a complete black-box approach, this is indeed a key point that will be later more documented with the enriching process of the documentation and the code itself. Worth to mention is that learned automata can be used not just for model checking but also to improve classical fuzzing by identifying more interesting states, this technique is named "Automata Guided Fuzzing" [6]. Another useful technique that can be used when an automaton is learned is differential analysis: once that we learned a model, ensured that tha it's correct for our needs, in future implementations we don't need to pass it through an LTL engine: it's enough to compare the two models, this approach has been used in SFADiff in an edversarial setting [7].

Working notes on AAL and the toolchain choice are under `notes/`.

### Measuring observed repeatability

Run `make learn name=template batches=core args="--repeat-measurement true"`
to estimate observed repeatability before learning. The flag accepts `true` or
`false` (default); the YAML equivalent is `repeat_measurement: true`.

The experiment samples 1,000 input words, executing each twice with a fresh
reset and comparing the entire abstract output sequence. Lengths are uniform
from 1 to 20; symbols are uniform over the selected, supported alphabet, with
replacement. A separate generator uses `--seed` and the sorted alphabet, so
matching alphabets and seeds produce identical test words across SUTs,
independently of learning. This adds 2,000 resets and at most 40,000 input steps.
Measurement bypasses the learning cache and property monitors; its counters are
reported separately. Total run time includes measurement.

For input word `x`, let `p_x(y)` be the probability of output word `y` after
reset. The target is `R = E_x[sum_y p_x(y)^2]` under the sampling distribution
above: the probability that two independent executions agree. The estimate is
`R_hat = agreeing_pairs / completed_pairs`. On completion, the conditional 95%
[Hoeffding interval](https://doi.org/10.1080/01621459.1963.10500830) is
`[R_hat - epsilon, R_hat + epsilon]`, clipped to `[0,1]`, where
`epsilon = sqrt(log(2/0.05)/(2*1000))`, approximately 0.043.
This bound requires independent sample pairs, independent executions given each
word, and a stationary reset distribution; the tool cannot establish these
assumptions. With history or timing dependence, treat the score as descriptive.

`<name>_repeatability.jsonl` saves every input word and both output words;
`<name>_repeatability.json` saves the estimate, interval, sampling settings and
counters. The same summary appears in `<name>_info.json` and the run report.
Execution failures save partial evidence and an `INCOMPLETE` summary without a
confidence interval, then abort. Observed disagreements make otherwise-holding
property verdicts inconclusive.

This estimates repeatability of the SUT, harness, reset and output abstraction
together. Stable errors also agree; pairs containing `REFUSED` or `NO_RESPONSE`
are counted separately. A score of one is not proof of determinism or correct
service. Comparing ARCA with CryptoLib additionally requires matched concrete
parameters, reset conditions and output semantics. The learned deterministic
Mealy machines themselves are deterministic by construction.

## Model Checking
The second step, to achieve our formal verification, as starting point is going to be the so called "Model Checking".
Model Checking (MC) consist in comparing the learned automata against a model that we consider correct.
MC can be done in different ways, in this case we will consider two approaches:
- LTL based Model Checking
- FSM based Model Checking

### LTL MC
LTL denotates Linear Temporal Logic [8].
Linear Temporal Logic is a logic that allows to reason about temporal properties along a sequence of states or time steps.

For example, a statement like $P =$ `"The elevator door is open"` in Propositional Logic (PL)—one of the classical logics that we all know—only evaluates a single static snapshot right now. It doesn't capture how the system behaves as time moves forward.

Meanwhile, a statement like $\diamond P$ ("Eventually, the elevator door will open") in LTL evaluates a whole timeline (a linear sequence of states). We can reason about relative order and future execution without ambiguity:

* $\diamond P$: **Eventually** $P$ becomes true at some point in the future timeline.
* $\square (\text{Request} \rightarrow \diamond \text{Ack})$: **Globally** (always), whenever a $\text{Request}$ occurs, an $\text{Ack}$ will **eventually** follow it.

For the current adapter the input alphabet is not generic; it is the SA-management operations `rekey`, `start`, `stop`, `expire` that are sent to the implementation.

A more appropriate example property for this alphabet is:

- `□(start → ◇(stop ∨ expire))`

This means: always, whenever a `start` operation is issued, the system should eventually respond with either `stop` or `expire`.

### FSM MC
Finite State Machine model checking is a complementary approach to LTL MC. Instead of verifying temporal formulas, it compares the learned FSM directly against a reference FSM that encodes the expected protocol behavior.

The idea is to check whether the learned machine follows the same happy path as the reference model. A valid learned model should allow only traces that are accepted by the reference FSM, or at least refine the expected behavior.

Example:
- reference FSM states: `Unkeyed`, `Keyed`, `Running`
- transitions:
    - `Unkeyed --rekey--> Keyed`
    - `Keyed --start--> Running`
    - `Running --stop--> Keyed`
    - `Running --expire--> Keyed`

If the learned automaton instead contains `Running --start--> Running`, or if it omits `Running --stop--> Keyed`, the FSM comparison detects a deviation from the expected happy path.

### LTL-MC vs FSM-MC: practical differences
At this point the following question comes in the mind of every architect: which one should we use?
The answer is depends, as always, sadly.

LTL-MC formulae are generally more intuitive ("all X after Y") and easy to describe in terms of language. This results in an easier access to both: test writing and test understanding. The downside is that checking with LTL requires to translate a formula in a Buchi automaton (another graph) then check it against the learned automata. BUT translation problem is problem is PSPACE-complete, $2^O(x)$ where x is the size of the LTL formula, in simple words a lot of time if the statement is complex.

FSM-MC is less exponential: compare the happy path against the learned automata requires $O(|M| \cdot |FSM| \cdot |\Sigma|)$ with M beying the learned model, FSM the happy path described above, and $\Sigma$ the alphabed.
This makes FSM-MC faster to check but is generally less intuitive to express.

(*) I'll use the notation SDLS/EP to indicate the combination of the two specifications [1][2] this is because they are deeply interconnect from the verification perspective: testing SDLS without EP doesn't really makes sense, especially with an approach like this were internal state of an implementation metters.

## Relation with my BsC Thesis
This project is part of my BsC thesis but not "just that". As you might have understood at this point AAL based testing can be differentiated once that a model is learned in several ways, I want to try to make this tool as complete as possible. Also I aim to give an example of intersection of 3 fields of the human knowledge:
- (1) space cybersecurity with particular focus on SDLS that is a key turning point in the field 
- formal methods with particular focus on:
    - (2) Automata Learning 
    - (3) model checking 
all of them in a real-case scenario and resulting in a usable framework.

All of this implies that the development of this tool will require far more time than the one that a thesis provides, for this reason it will dissert just about a part of the final tool and more from the theoritical/accademical point of view.
For this reason refer to the working notes under `notes/`, my main site or prompt me directly.

# Code organization (quick)

Data flow: `adapter → SUL → learner + equivalence oracles → model on disk → checks → report`.
Every hop between components is a file (`.dot`, `.aut`, `_info.json`, `_trace.log`, `_findings.json`).

| Path | Role |
|---|---|
| `adapter-api/` | Adapter contract (`PROTOCOL.md`), stdio line-protocol client, `AdapterSUL`/`ReadoutSUL`, conformance kit, reference C codec (`codec-c/`) |
| `adapters/<name>/` | One SUT each: `adapter.yaml` (status map, readout, invariants), Dockerfile, harness. `template/` is the fake harness used by the tests |
| `catalogue/` | Spec IR, alphabets and batches, reference FSM, property monitors (`properties/`), attack catalogue (`attacks/`, `attacker-capabilities.yaml`) |
| `config/run.yaml` | Default run settings (learner, equivalence oracle, schedule) |
| `core/.../learn` | `learn`: learner and equivalence-oracle factories, sound-BBC state oracle, readout lasso oracle, repetition oracle |
| `core/.../explore` | Exploration portfolio run ahead of the equivalence oracle (cycles, transition pairs, bounded sequences, trace frontier, reference models) |
| `core/.../property` | Tracker-DFA monitors: product emptiness (`check`), black-box checking during learning, runtime monitor (`schedule: per_query`), passive `monitor`, readout invariants, `check --reference` |
| `core/.../ltsmin` | `ltsmin`: readout-labelled LTSmin cross-check of every monitor |
| `core/.../stress` | `stress`: self-loop repetition oracle and `--k auto` cycle arithmetic |
| `core/.../validate` | `validate`: independent validation of a frozen model (reset preflight + suites) |
| `core/.../discover` | `discover`: persistent corpus, trace/model mutations, post-convergence discovery |
| `core/.../report` | Model I/O, `.aut` export (`lts`), `diff`, `compare`, run report |
| `scripts/` | `gen-properties.py` (generates `catalogue/properties/`), `check-properties.py` (Python reference checker), `check-attacks.py`, `wp-campaign.py` |

CLI subcommands (`java -jar core/target/autosdls.jar <cmd> --help`): `learn`, `adapter-check`,
`reset-check`, `check`, `ltsmin`, `monitor`, `stress`, `diff`, `compare`, `lts`, `report`,
`validate`, `discover`. The Makefile wraps the common ones; its header comment lists them.


# Using the framework

## Frame exploration

The CryptoLib adapter supports opt-in batches `D2` (saved-frame replay and receive sequence
boundaries) and `D3` (ApplySecurity with an independent persistent sender sequence counter).
Rebuild the adapter after changing its harness, then start with a small receive-side campaign:

```sh
make build-adapter name=cryptolib
make learn name=cryptolib batches=core,D0,D2 args="--eq random-wp --repetitions 8 --schedule per_query"
```

`APPLY_VALID` retains its receiver-relative frame-generation behavior. `APPLY_TX_VALID` in `D3`
uses the increment performed by CryptoLib and saves the resulting frame; receiver operations do
not advance the sender counter. The current profile is authentication-only TC, with shared SA/key
lifecycle configuration. `PROC_SAVED` delivers the exact saved bytes without consuming them,
including after stop/start or key changes. Before a successful apply it returns `NO_FRAME`, a
harness outcome that leaves the query usable. RESET clears saved frames and resets the counters.

D2 probes the receive window edge, zero, 65535, and the previous sequence number. As in D0,
these generated probes use an unset-MAC template when the current SA/key cannot mint a frame;
use saved frames to isolate receive behavior after lifecycle changes. D3 can expose a large
counter-dependent state space; test it separately before combining batches. The coarse adapter
readout is not sufficient to establish equivalence for these new operations.

`--repetitions N` (or `equivalence.repetitions` in run YAML, default `0`) tests hypothesis self-loops
N times followed by each one-symbol continuation. Reproducible divergences are replayed twice
without the membership cache and returned to the learner before the configured conformance
oracle runs. This is additional bounded exploration, not a completeness guarantee. Run statistics
include `repetition_counterexamples`; stress reports preserve the complete failing continuation.
Existing property definitions remain unchanged; the new symbols do not add normative verdicts.

`autosdls stress --k auto` replaces the fixed repetition sweep with cycle arithmetic: the
per-application readout deltas of a self-loop are inferred by double execution, the adapter's
`invariants:` (PROTOCOL.md) turn them into a targeted `k* = floor((limit − init)/delta)`, and the
probe repeats only to the first predicted invariant trip `k* + 1`, evaluating the invariants on
every repetition's readout — so a counter crossing a declared bound is a guard-level finding at
its minimal depth, even when no output ever changes. Needs an adapter with `observe: fsr` and
per-query invariants (bound/conservation/monotone).

The CryptoLib v1.5 integration regression can also run directly against a rebuilt adapter image:

```sh
python3 adapters/cryptolib/harness/test_data_plane.py docker run --rm -i autosdls-adapter-cryptolib
```

With the AFL++ profile (TC frames with a segment header and FECF, nasa/CryptoLib PR #442's fuzz
configuration) the same regression also checks the profile round-trip and the FECF check:

```sh
python3 adapters/cryptolib/harness/test_data_plane.py docker run --rm -i -e AUTOSDLS_PROFILE=afl autosdls-adapter-cryptolib
```

# Future Work

# References
[1] https://ccsds.org/Pubs/355x1b1.pdf <br/>
[2] https://ccsds.org/Pubs/355x0b2.pdf <br/>
[3] https://medium.com/@edi.muskardin/automata-learning-a-gentle-introduction-82f7ec21d50d <br/>
[4] https://www.hsu-hh.de/imb/wp-content/uploads/sites/677/2021/09/DX-2021_paper_6.pdf <br/>
[5] <br/>
[6] https://www.usenix.org/system/files/usenixsecurity23-zhang-cen.pdf<br/>
[7] https://www.cs.columbia.edu/~suman/docs/sfadiff.pdf <br/>
[8] https://ieeexplore.ieee.org/document/4567924 <br/>
