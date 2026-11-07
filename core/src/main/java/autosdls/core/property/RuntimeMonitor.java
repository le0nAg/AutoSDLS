package autosdls.core.property;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.ReadoutSUL;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.oracle.MembershipOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * The runtime monitor of {@code schedule: per_query}: a SUL wrapper that steps one
 * {@link MonitorDfa} per applicable catalogue monitor on every executed {@code (input, output)}
 * pair of every query - membership or equivalence - with the normative {@link MonitorDfa#step}
 * semantics, reset to the initial states at each query ({@link #pre}). A monitor that reaches
 * {@code BAD} yields a <em>candidate</em> finding (the query so far is its witness); the
 * candidate is confirmed by the same replay path as a black-box-checking witness at the next safe
 * point, the head of the equivalence-oracle chain ({@link #confirmOracle}) - a query must not be
 * replayed from inside another query - and a confirmed monitor retires, as a disproved property
 * oracle does. Effect monitors ({@code .e}) are recompiled with the confirmed {@code .r} set at
 * that point too, so their {@code unless_violated} edges see the same verdicts as in
 * {@link DfaPropertyOracle}.
 * <p>
 * The runtime monitor changes <em>when</em> a violation is seen, never <em>which</em> monitors
 * are violated: the per-hypothesis oracles and the final-model check still run ({@code per_query}
 * is {@code per_hypothesis} plus the wrapper), and a runtime witness is a trace the learner's
 * queries produced anyway. Query indices are the trace log's {@code #<n>}, so a runtime detection
 * can be replayed offline with {@code autosdls monitor}.
 */
public final class RuntimeMonitor implements ReadoutSUL {

    /** One monitor tripped at runtime: where, on what, and whether the replay confirmed it. */
    public record Detection(String monitor, long query, int step, Finding finding, boolean confirmed, int confirmedAtHypothesis) {
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("query", query);
            m.put("step", step);
            m.put("witness", finding.trace());
            m.put("edge", finding.edge());
            m.put("confirmed", confirmed);
            m.put("evidence", finding.evidence().name());
            m.put("reproduction", finding.reproduction().name());
            m.put("replay_outputs", finding.replayOutputs());
            m.put("hypothesis_states", confirmedAtHypothesis);
            return m;
        }
    }

    /**
     * One adapter-declared invariant tripped at runtime: the readout that broke it, in query
     * context. Not a catalogue {@link Finding} - adapter sanity claims stay out of the property
     * verdicts; the readout snapshot is the evidence, and a deterministic readout re-detects it
     * on any rerun, so there is no replay/confirm cycle.
     */
    public record InvariantDetection(String id, String template, String message, long query, int step,
                                     Map<String, String> readout, List<String> inputs, List<String> outputs) {
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("query", query);
            m.put("step", step);
            m.put("readout", readout);
            m.put("witness", inputs);
            m.put("outputs", outputs);
            m.put("message", message);
            return m;
        }
    }

    private final SUL<String, String> inner;
    private final List<PropertySpec> specs;
    private final Map<String, String> initialStates;
    private final List<String> inputs;
    private final Set<String> outputs;
    private final PrintStream log;
    private final ReadoutInvariants invariants;

    private final Map<String, MonitorDfa> dfas = new LinkedHashMap<>();
    private final Map<String, String> state = new LinkedHashMap<>();
    private final Set<String> retired = new HashSet<>();
    private final Map<String, Detection> detections = new LinkedHashMap<>();
    private final Map<String, InvariantDetection> invariantDetections = new LinkedHashMap<>();
    private final List<Detection> pending = new ArrayList<>();
    private final List<String> queryIn = new ArrayList<>();
    private final List<String> queryOut = new ArrayList<>();
    private long query;
    private long stepsMonitored;
    private boolean replaying;

    public RuntimeMonitor(SUL<String, String> inner, Collection<PropertySpec> catalogue, Collection<String> inputs,
                          Collection<String> outputs, Map<String, String> initialStates, PrintStream log) {
        this(inner, catalogue, inputs, outputs, initialStates, List.of(), log);
    }

    /**
     * With the adapter's sanity invariants ({@code adapter.yaml invariants:}): evaluated against
     * the OBSERVE readout once per RESET and once per step - one extra observation per step, so
     * only when the adapter declares any. The observation happens through this wrapper's own
     * {@link #readout()}, i.e. on the live SUL the monitors already run on.
     */
    public RuntimeMonitor(SUL<String, String> inner, Collection<PropertySpec> catalogue, Collection<String> inputs,
                          Collection<String> outputs, Map<String, String> initialStates,
                          Collection<AdapterDescriptor.Invariant> invariants, PrintStream log) {
        this.inner = inner;
        this.specs = PropertyCatalogue.twoPassOrder(catalogue).stream().filter(s -> s.applicable(inputs)).toList();
        this.initialStates = Map.copyOf(initialStates);
        this.inputs = List.copyOf(inputs);
        this.outputs = PropertyChecker.withSinks(outputs);
        this.invariants = new ReadoutInvariants(List.copyOf(invariants));
        this.log = log;
        recompile();
    }

    private Set<String> confirmedViolated() {
        Set<String> v = new HashSet<>();
        detections.forEach((k, d) -> { if (d.confirmed()) v.add(k); });
        return v;
    }

    private void recompile() {
        Set<String> violated = confirmedViolated();
        for (PropertySpec spec : specs) {
            MonitorDfa dfa = MonitorDfa.compile(spec, initialStates.get(spec.machine()), violated, inputs, outputs);
            Detection d = detections.get(spec.monitorName());
            if (spec.isEffectVariant() && d != null
                    && !MonitorDfa.isBad(dfa.run(d.finding().inputs(), d.finding().outputs()))) {
                detections.remove(spec.monitorName());
                retired.remove(spec.monitorName());
                pending.removeIf(p -> p.monitor().equals(spec.monitorName()));
                log.println("[runtime] " + spec.monitorName() + ": witness invalidated by prerequisite verdicts");
            }
            if (!retired.contains(spec.monitorName())) dfas.put(spec.monitorName(), dfa);
        }
    }

    /** Monitors the SUL has tripped so far (confirmed or pending), by monitor name. */
    public Map<String, Detection> detections() { return Map.copyOf(detections); }

    /** Adapter invariants tripped so far, by invariant id ({@code INV-} findings' raw form). */
    public Map<String, InvariantDetection> invariantDetections() { return Map.copyOf(invariantDetections); }

    public boolean anyConfirmed() { return detections.values().stream().anyMatch(Detection::confirmed); }

    public Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("monitors", specs.size());
        m.put("queries", query);
        m.put("steps_monitored", stepsMonitored);
        Map<String, Object> d = new LinkedHashMap<>();
        detections.forEach((k, x) -> d.put(k, x.toJson()));
        m.put("tripped", d);
        if (!invariants.isEmpty()) {
            m.put("invariants_monitored", invariants.size());
            Map<String, Object> iv = new LinkedHashMap<>();
            invariantDetections.forEach((k, x) -> iv.put(k, x.toJson()));
            m.put("invariants_tripped", iv);
        }
        return m;
    }

    /** All actual observations, including those whose independent replay differed. */
    public List<Finding> findings() {
        return detections.values().stream().map(Detection::finding).toList();
    }

    @Override
    public void pre() {
        inner.pre();
        query++;
        if (replaying) return;
        queryIn.clear();
        queryOut.clear();
        for (String m : dfas.keySet()) {
            state.put(m, dfas.get(m).initial());
        }
        if (!invariants.isEmpty()) {
            Map<String, String> ro = readout();
            if (!ro.isEmpty()) {
                invariants.atReset(ro).forEach(v -> recordInvariant(v, 0));
            }
        }
    }

    @Override
    public void post() {
        inner.post();
    }

    @Override
    public String step(String in) {
        String out = inner.step(in);
        if (replaying) return out;
        queryIn.add(in);
        queryOut.add(out);
        stepsMonitored++;
        for (Map.Entry<String, MonitorDfa> e : dfas.entrySet()) {
            String m = e.getKey();
            if (retired.contains(m)) continue;
            // a candidate waiting for replay, or a confirmed one, needs no second detection; one whose
            // replay differed stays on record but leaves the monitor listening for a repeat
            Detection earlier = detections.get(m);
            if (earlier != null && earlier.finding().reproduction() != Finding.Reproduction.DIFFERED) continue;
            String q = state.get(m);
            if (MonitorDfa.isAbsorbing(q)) continue;
            MonitorDfa.Step s = e.getValue().step(q, in, out);
            state.put(m, s.to());
            if (MonitorDfa.isBad(s.to())) {
                ProductSearch.Witness w = new ProductSearch.Witness(Word.fromList(queryIn), Word.fromList(queryOut), s.fired());
                Detection d = new Detection(m, query, queryIn.size(), Finding.of(e.getValue().spec(), w, false).observed(), false, -1);
                detections.put(m, d);
                pending.add(d);
                log.println("[runtime] " + m + " tripped on query #" + query + " step " + queryIn.size() + ": " + d.finding().trace());
            }
        }
        if (!invariants.isEmpty()) {
            Map<String, String> ro = readout();
            if (!ro.isEmpty()) {
                invariants.atStep(ro).forEach(v -> recordInvariant(v, queryIn.size()));
            }
        }
        return out;
    }

    private void recordInvariant(ReadoutInvariants.Violation v, int step) {
        invariantDetections.put(v.id(), new InvariantDetection(v.id(), v.template(), v.message(),
                query, step, Map.copyOf(v.readout()), List.copyOf(queryIn), List.copyOf(queryOut)));
        log.println("[runtime] invariant " + v.id() + " tripped on query #" + query + " step " + step
                + ": " + (v.message().isEmpty() ? v.template() : v.message()) + " (readout " + v.readout() + ")");
    }

    @Override
    public boolean canFork() { return false; }

    @Override
    public Map<String, String> readout() {
        return inner instanceof ReadoutSUL r ? r.readout() : Map.of();
    }

    /**
     * The confirmation step, placed at the head of the equivalence-oracle chain: every pending
     * candidate is replayed through {@code replay} (an uncached SUT oracle); if the SUT answers as
     * recorded the monitor is confirmed and retired; otherwise the observation and differing replay
     * are retained as nonrepeatable evidence. Never a counterexample.
     */
    public MealyEquivalenceOracle<String, String> confirmOracle(MembershipOracle<String, Word<String>> replay) {
        return (MealyMachine<?, String, ?, String> hyp, Collection<? extends String> ins) -> {
            confirmPending(replay, hyp.size());
            return null;
        };
    }

    /** Replays the pending candidates now (used by the confirm oracle and once more after learning). */
    public void confirmPending(MembershipOracle<String, Word<String>> replay, int hypothesisStates) {
        if (pending.isEmpty()) return;
        List<Detection> batch = new ArrayList<>(pending);
        pending.clear();
        batch.sort(Comparator.comparing(d -> d.monitor().endsWith(".e")));
        replaying = true;
        try {
            for (Detection d : batch) {
                if (!detections.containsKey(d.monitor())) continue;
                DefaultQuery<String, Word<String>> q = new DefaultQuery<>(Word.fromList(d.finding().inputs()));
                replay.processQuery(q);
                List<String> sut = q.getOutput().asList();
                if (sut.equals(d.finding().outputs())) {
                    detections.put(d.monitor(), new Detection(d.monitor(), d.query(), d.step(), d.finding().confirmed(sut), true, hypothesisStates));
                    retired.add(d.monitor());
                    dfas.remove(d.monitor());
                    recompile();
                    log.println("[runtime] " + d.monitor() + " confirmed on the SUT (query #" + d.query() + "); monitor retired");
                } else {
                    detections.put(d.monitor(), new Detection(d.monitor(), d.query(), d.step(),
                            d.finding().notReproduced(sut), false, hypothesisStates));
                    log.println("[runtime] " + d.monitor() + ": replay of query #" + d.query() + " answered differently; observation retained");
                }
            }
        } finally {
            replaying = false;
        }
    }
}
