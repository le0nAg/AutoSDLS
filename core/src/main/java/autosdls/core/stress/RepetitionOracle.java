package autosdls.core.stress;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import autosdls.adapter.AdapterDescriptor;
import autosdls.core.ltsmin.StateLabels;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.ReadoutInvariants;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;

/**
 * The self-loop repetition oracle of {@code notes/improvements.md §5}. A learned model claims,
 * for every self-loop {@code (q, s, o)}, that applying {@code s} in {@code q} answers {@code o}
 * and stays in {@code q}; so applying {@code s} {@code k} times from {@code q} must keep answering
 * {@code o}. A different answer at the {@code i}-th repetition is state the Mealy model cannot
 * represent (a counter, a table that fills up) — a hidden-state / resource-leak finding, not a
 * property verdict. Drives any {@link SUL}: the adapter in production, a simulator in tests.
 */
public final class RepetitionOracle {

    private RepetitionOracle() {}

    /**
     * @param state       state index (position in the model's state list; the id for CompactMealy)
     * @param readout     the state's readout labels ({@code machine -> state name}) when known, else {@code null}
     * @param access      shortest input word from the initial state to {@code state}
     * @param input       the self-loop input
     * @param expected    the model's self-loop output
     * @param got         what the SUT answered instead
     * @param repetitions the repetition at which the output changed ({@code 1..k})
     */
    /**
     * @param kind             {@code "repeat"} = the repeated self-loop's own output changed at the
     *                         {@code repetitions}-th application; {@code "continuation"} = the
     *                         self-loop's output stayed constant for {@code repetitions} reps, but a
     *                         valid continuation replayed afterwards degraded (loss of service that a
     *                         constant rejection code hides)
     * @param continuationStep for {@code "continuation"}, the continuation symbol that first diverged
     */
    public record Divergence(int state, Map<String, String> readout, List<String> access,
                             String input, String expected, String got, int repetitions,
                             String kind, String continuationStep, List<String> continuation) {

        /** Repeat divergence, the original shape. */
        public static Divergence repeat(int state, Map<String, String> readout, List<String> access,
                                        String input, String expected, String got, int repetitions) {
            return new Divergence(state, readout, access, input, expected, got, repetitions, "repeat", null, List.of());
        }

        /** Continuation degradation after {@code k} reps of {@code input}. */
        public static Divergence continuation(int state, Map<String, String> readout, List<String> access,
                                              String input, int k, List<String> continuation, String expected, String got) {
            return new Divergence(state, readout, access, input, expected, got, k, "continuation", continuation.getLast(), List.copyOf(continuation));
        }

        /** The reproduction: {@code RESET · access · input × repetitions [· continuationStep]}. */
        public String reproduction() {
            String base = "RESET · " + (access.isEmpty() ? "" : String.join(" · ", access) + " · ")
                    + input + " × " + repetitions;
            return continuationStep == null ? base : base + " · " + String.join(" · ", continuation);
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", state);
            m.put("readout", readout);
            m.put("access", access);
            m.put("input", input);
            m.put("expected", expected);
            m.put("got", got);
            m.put("repetitions", repetitions);
            m.put("kind", kind);
            m.put("continuation_step", continuationStep);
            m.put("continuation", continuation);
            m.put("reproduction", reproduction());
            return m;
        }
    }

    /**
     * @param divergences       one per self-loop whose output changed (the first change only)
     * @param selfLoops         self-loops of the selected states and inputs, before any skipping
     * @param tested            self-loops actually repeated {@code k} times (or until divergence)
     * @param skippedSink       self-loops whose model output is a sink ({@code REFUSED}, {@code NO_RESPONSE})
     * @param statesSkippedDrift states whose access sequence the SUT did not replay as the model says
     * @param counters          cycle arithmetic ({@code --k auto}): the inferred counters per probed loop
     * @param invariantTrips    invariants tripped on a repetition's readout (guard-level findings:
     *                          the field crossed its bound before — or without — any output change)
     * @param steps             symbols sent to the SUT
     * @param resets            resets sent to the SUT
     * @param driftWords        for each drifted state, its access sequence up to and including the
     *                          first input the SUT answered differently from the model
     */
    public record Result(List<Divergence> divergences, int selfLoops, int tested, int skippedSink,
                         int statesSkippedDrift, List<LoopCounters> counters,
                         List<InvariantTrip> invariantTrips, long steps, long resets,
                         List<List<String>> driftWords) {

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("self_loops", selfLoops);
            m.put("tested", tested);
            m.put("skipped_sink", skippedSink);
            m.put("states_skipped_drift", statesSkippedDrift);
            m.put("counters", counters.stream().map(LoopCounters::toJson).toList());
            m.put("invariant_trips", invariantTrips.stream().map(InvariantTrip::toJson).toList());
            m.put("steps", steps);
            m.put("resets", resets);
            m.put("divergences", divergences.stream().map(Divergence::toJson).toList());
            return m;
        }

        public String summary() {
            return "STRESS: " + divergences.size() + " divergence(s) in " + tested + " self-loops"
                    + (skippedSink > 0 ? " (" + skippedSink + " sink loops skipped)" : "")
                    + (statesSkippedDrift > 0 ? " (" + statesSkippedDrift + " state(s) skipped: replay drift)" : "")
                    + (!invariantTrips.isEmpty() ? " (" + invariantTrips.size() + " invariant trip(s) on repetition readouts)" : "")
                    + ", " + steps + " steps / " + resets + " resets";
        }
    }

    /**
     * An adapter-declared invariant tripped on a repetition's readout ({@code --k auto} evaluates
     * the adapter's {@code invariants:} once per repetition through the same
     * {@link autosdls.core.property.ReadoutInvariants} the runtime monitor uses). Guard-level
     * evidence: the readout shows the field crossing its bound, at whatever repetition that
     * happens — before, or instead of, any output the model could notice.
     *
     * @param state      the model state whose self-loop was being repeated
     * @param readout    the state's readout labels when known, else {@code null}
     * @param access     the state's access sequence
     * @param input      the repeated self-loop input
     * @param id         the invariant id ({@code adapter.yaml invariants:})
     * @param template   the tripped template
     * @param message    the invariant's message
     * @param repetition the repetition whose readout broke it ({@code 1..k})
     * @param readoutEvidence the readout that broke it
     */
    public record InvariantTrip(int state, Map<String, String> readout, List<String> access, String input,
                                String id, String template, String message, int repetition,
                                Map<String, String> readoutEvidence) {

        /** The reproduction: {@code RESET · access · input × repetition}. */
        public String reproduction() {
            return "RESET · " + (access.isEmpty() ? "" : String.join(" · ", access) + " · ")
                    + input + " × " + repetition;
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", state);
            m.put("readout", readout);
            m.put("access", access);
            m.put("input", input);
            m.put("invariant", id);
            m.put("template", template);
            m.put("message", message);
            m.put("repetition", repetition);
            m.put("evidence_readout", readoutEvidence);
            m.put("reproduction", reproduction());
            return m;
        }
    }

    /**
     * Cycle arithmetic of one self-loop ({@code --k auto}): what was inferred, and the probe
     * budget the counters justified. {@code probeK = 0} means no counter gave a target — the
     * loop was not probed, and the counters are the (unbounded) finding.
     */
    public record LoopCounters(int state, Map<String, String> readout, List<String> access, String input,
                               int probeK, List<CycleArithmetic.Counter> counters) {

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", state);
            m.put("readout", readout);
            m.put("access", access);
            m.put("input", input);
            m.put("probe_k", probeK);
            m.put("counters", counters.stream().map(CycleArithmetic.Counter::toJson).toList());
            return m;
        }
    }

    /**
     * @param k               repetitions per self-loop; ignored when {@code cycleArithmetic} (the
     *                        per-loop probe budget comes from the inferred counters instead)
     * @param inputFilter     which inputs to stress ({@code null} = all)
     * @param states          state indices to stress ({@code null} = all)
     * @param labels          state index -> readout labels, for the report ({@code null} = none)
     * @param cycleArithmetic {@code --k auto}: infer per-loop repetition counts from readout deltas
     *                        and the adapter's invariants (needs a {@link autosdls.adapter.ReadoutSUL})
     * @param invariants      the adapter's {@code invariants:} for cycle arithmetic and the
     *                        per-repetition guard-level evaluation
     */
    public record Options(int k, Predicate<String> inputFilter, Set<Integer> states,
                          Map<Integer, Map<String, String>> labels, boolean cycleArithmetic,
                          List<AdapterDescriptor.Invariant> invariants) {

        public Options(int k, Predicate<String> inputFilter, Set<Integer> states, Map<Integer, Map<String, String>> labels) {
            this(k, inputFilter, states, labels, false, List.of());
        }

        public static Options all(int k) {
            return new Options(k, null, null, null, false, List.of());
        }

        boolean wantsInput(String i) {
            return inputFilter == null || inputFilter.test(i);
        }

        boolean wantsState(int index) {
            return states == null || states.contains(index);
        }
    }

    /**
     * Runs the oracle. Each self-loop is one trial: {@code pre()} (RESET), replay the state's
     * access sequence checking every output against the model, then repeat the input up to
     * {@code k} times. A state whose access sequence drifts from the model is skipped with a
     * warning on {@code log} (all its loops share that sequence).
     */
    public static <S, T> Result run(MealyMachine<S, String, T, String> model, List<String> inputs,
                                    SUL<String, String> sul, Options o, PrintStream log) {
        return run(model, inputs, sul, o, List.of(), log);
    }

    /**
     * As {@link #run(MealyMachine, List, SUL, Options, PrintStream)}, but after each self-loop's
     * repetitions complete <em>without</em> a repeat-divergence, a valid {@code continuation} is
     * replayed from the same state and its outputs are compared against the model.
     * This surfaces loss of service that a constant rejection code hides — e.g. a store that fills
     * up over repeated rejected operations while each rejection keeps answering the same code, until
     * a later valid operation fails. The model is the benign control: the continuation matches it on
     * a fresh instance by construction, so a mismatch here is degradation caused by the repetitions.
     *
     * <p>With {@link Options#cycleArithmetic()} ({@code stress --k auto}, {@code sul} a
     * {@link autosdls.adapter.ReadoutSUL} with adapter-declared invariants), {@code k} is not
     * swept: per loop, the per-application readout deltas are inferred by double execution, the
     * adapter's bound/conservation/monotone templates turn them into a targeted
     * {@code k* = floor((limit − init)/delta)} (last in-bounds repetition), and the probe repeats
     * only to the first predicted trip {@code k* + 1} — evaluating the same invariants on each
     * repetition's readout, so a field crossing its bound is a guard-level finding even when no
     * output ever changes.
     */
    public static <S, T> Result run(MealyMachine<S, String, T, String> model, List<String> inputs,
                                    SUL<String, String> sul, Options o, List<String> continuation, PrintStream log) {
        if (o.k() < 1 && !o.cycleArithmetic()) {
            throw new IllegalArgumentException("k must be >= 1, got " + o.k());
        }
        List<AdapterDescriptor.Invariant> invariants = CycleArithmetic.perQueryInvariants(o.invariants());
        if (o.cycleArithmetic() && (!(sul instanceof autosdls.adapter.ReadoutSUL) || invariants.isEmpty())) {
            throw new IllegalArgumentException("--k auto needs a ReadoutSUL (adapter with observe:) "
                    + "and per-query invariants (bound/conservation/monotone) in adapter.yaml");
        }
        List<S> states = new ArrayList<>(model.getStates());
        Map<S, List<String>> access = StateLabels.accessSequences(model, inputs);
        List<Divergence> divergences = new ArrayList<>();
        List<LoopCounters> loopCounters = new ArrayList<>();
        List<InvariantTrip> trips = new ArrayList<>();
        int selfLoops = 0;
        int tested = 0;
        int skippedSink = 0;
        int drift = 0;
        List<List<String>> driftWords = new ArrayList<>();
        long steps = 0;
        long resets = 0;

        for (S q : states) {
            int index = states.indexOf(q);
            List<String> seq = access.get(q);
            if (seq == null || !o.wantsState(index)) {
                continue; // unreachable, or not selected
            }
            List<String> loops = new ArrayList<>();
            for (String i : inputs) {
                T t = model.getTransition(q, i);
                if (t != null && q.equals(model.getSuccessor(t)) && o.wantsInput(i)) {
                    selfLoops++;
                    if (PropertySpec.isLostOutput(model.getTransitionOutput(t))) {
                        skippedSink++;
                    } else {
                        loops.add(i);
                    }
                }
            }
            boolean drifted = false;
            for (String s : loops) {
                String expected = model.getOutput(q, s);
                resets += SulReset.reset(sul, log, "stress");
                try {
                    // Replay the access sequence; the model must agree, else this state is not where we think.
                    S cur = model.getInitialState();
                    int replayed = 0;
                    for (String i : seq) {
                        replayed++;
                        String got = sul.step(i);
                        steps++;
                        String exp = model.getOutput(cur, i);
                        if (!got.equals(exp)) {
                            log.println("[stress] replay drift at " + seq + " (state " + index + "): model says " + exp
                                    + ", SUT answered " + got + " on " + i + "; skipping state " + index);
                            driftWords.add(List.copyOf(seq.subList(0, replayed)));
                            drifted = true;
                            break;
                        }
                        cur = model.getSuccessor(cur, i);
                    }
                    if (drifted) {
                        break;
                    }
                    Map<String, String> readout = o.labels() == null ? null : o.labels().get(index);

                    int trialK = o.k();
                    if (o.cycleArithmetic()) {
                        // --- inference: double execution in this control state — the readouts after
                        // the first and second application differ by exactly one application's effect
                        autosdls.adapter.ReadoutSUL ro = (autosdls.adapter.ReadoutSUL) sul;
                        Map<String, String> r0 = ro.readout();
                        String got1 = sul.step(s);
                        steps++;
                        if (!got1.equals(expected)) {
                            divergences.add(Divergence.repeat(index, readout, seq, s, expected, got1, 1));
                            continue; // this loop broke before any arithmetic applied; the state's others may not
                        }
                        Map<String, String> r1 = ro.readout();
                        String got2 = sul.step(s);
                        steps++;
                        if (!got2.equals(expected)) {
                            divergences.add(Divergence.repeat(index, readout, seq, s, expected, got2, 2));
                            continue;
                        }
                        Map<String, String> r2 = ro.readout();
                        List<CycleArithmetic.Counter> cs = CycleArithmetic.infer(r0, r1, r2, invariants);
                        trialK = CycleArithmetic.probeK(cs);
                        loopCounters.add(new LoopCounters(index, readout, seq, s, trialK, cs));
                        if (trialK == 0) {
                            continue; // no bound gives a target; the counters are the finding
                        }
                        // fresh query: the probe counts repetitions from the inferred init value
                        resets += SulReset.reset(sul, log, "stress");
                        cur = model.getInitialState();
                        int probePos = 0;
                        for (String i : seq) {
                            probePos++;
                            String got = sul.step(i);
                            steps++;
                            if (!got.equals(model.getOutput(cur, i))) {
                                log.println("[stress] replay drift on the probe query (state " + index + "); skipping");
                                driftWords.add(List.copyOf(seq.subList(0, probePos)));
                                drifted = true;
                                break;
                            }
                            cur = model.getSuccessor(cur, i);
                        }
                        if (drifted) {
                            break;
                        }
                    }
                    tested++;
                    ReadoutInvariants guard = o.cycleArithmetic()
                            ? new ReadoutInvariants(invariants) : null;
                    if (guard != null) {
                        // seed the per-query baseline: the readout the repetitions start from, so a
                        // monotone violation registers at the first repetition that moves the field
                        guard.atStep(((autosdls.adapter.ReadoutSUL) sul).readout());
                    }
                    boolean repeatDiverged = false;
                    for (int rep = 1; rep <= trialK; rep++) {
                        String got = sul.step(s);
                        steps++;
                        if (!got.equals(expected)) {
                            divergences.add(Divergence.repeat(index, readout, seq, s, expected, got, rep));
                            repeatDiverged = true;
                            break;
                        }
                        if (guard != null) {
                            Map<String, String> ro = ((autosdls.adapter.ReadoutSUL) sul).readout();
                            for (ReadoutInvariants.Violation v : guard.atStep(ro)) {
                                trips.add(new InvariantTrip(index, readout, seq, s, v.id(), v.template(),
                                        v.message(), rep, Map.copyOf(ro)));
                                log.println("[stress] invariant " + v.id() + " tripped at repetition " + rep
                                        + " of " + s + " (state " + index + "): " + v.message() + " (readout " + ro + ")");
                            }
                        }
                    }
                    // Valid continuation after the repeated op: catch loss of service the constant
                    // rejection code hides. The model is the benign control (matches on a fresh SUT).
                    if (!repeatDiverged && !continuation.isEmpty()) {
                        S pos = q;
                        List<String> prefix = new ArrayList<>();
                        for (String c : continuation) {
                            T ct = model.getTransition(pos, c);
                            if (ct == null) {
                                break; // continuation leaves the model; cannot compare
                            }
                            prefix.add(c);
                            String expC = model.getTransitionOutput(ct);
                            String gotC = sul.step(c);
                            steps++;
                            if (!gotC.equals(expC)) {
                                divergences.add(Divergence.continuation(index, readout, seq, s, trialK, prefix, expC, gotC));
                                break;
                            }
                            pos = model.getSuccessor(ct);
                        }
                    }
                } finally {
                    sul.post();
                }
            }
            if (drifted) {
                drift++;
            }
        }
        return new Result(List.copyOf(divergences), selfLoops, tested, skippedSink, drift,
                List.copyOf(loopCounters), List.copyOf(trips), steps, resets, List.copyOf(driftWords));
    }
}
