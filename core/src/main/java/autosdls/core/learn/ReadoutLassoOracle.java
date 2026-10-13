package autosdls.core.learn;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.ReadoutSUL;
import autosdls.core.ltsmin.LtsminClause;
import autosdls.core.ltsmin.LtsminRenderer;
import autosdls.core.ltsmin.ReadoutLtsmin;
import autosdls.core.ltsmin.StateLabels;
import autosdls.core.property.Finding;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.Verdict;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.modelchecking.Lasso.MealyLasso;
import net.automatalib.word.Word;
import net.automatalib.word.WordBuilder;

/**
 * Proposes witnesses on readout-labelled hypotheses, then evaluates the safety clause on actual
 * before/after observations. Repeated readouts do not prove state equality or a liveness violation.
 */
public final class ReadoutLassoOracle implements MealyEquivalenceOracle<String, String> {

    public record Violation(String monitor, String formula, Word<String> inputs, Word<String> outputs,
                            int hypothesisStates, List<Map<String, String>> observations,
                            Word<String> replayOutputs, List<Map<String, String>> replayObservations,
                            boolean reproduced) {
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("formula", formula);
            m.put("inputs", inputs.asList());
            m.put("outputs", outputs.asList());
            m.put("hypothesis_states", hypothesisStates);
            m.put("observations", observations);
            m.put("replay_outputs", replayOutputs.asList());
            m.put("replay_observations", replayObservations);
            m.put("evidence", reproduced ? "REPRODUCED" : "OBSERVED");
            m.put("reproduction", reproduced ? "MATCHED" : "DIFFERED");
            return m;
        }
    }

    private final SUL<String, String> sul;
    private final ReadoutSUL readouts;
    private final Map<String, AdapterDescriptor.Readout> machines;
    private final List<PropertySpec> catalogue;
    private final Map<String, List<LtsminClause>> clauses;
    private final int unfolds;
    private final PrintStream log;

    private final Map<String, Violation> violations = new LinkedHashMap<>();
    /** Monitors whose clauses need a machine without consistent representative labels; recomputed per {@link #label}. */
    private final Map<String, String> labelGaps = new LinkedHashMap<>();
    /** Monitors whose model candidate was not established (or not repeated) on actual observations; persistent. */
    private final Map<String, String> candidateGaps = new LinkedHashMap<>();
    private final Set<String> inadequateMachines = new LinkedHashSet<>();
    private int hypothesesChecked, clausesChecked, lassosValidated, hypothesisCounterexamples;
    private long queries;

    public ReadoutLassoOracle(SUL<String, String> sul, ReadoutSUL readouts, Map<String, AdapterDescriptor.Readout> machines,
                              List<PropertySpec> catalogue, Map<String, List<LtsminClause>> clauses, int unfolds, PrintStream log) {
        this.sul = sul;
        this.readouts = readouts;
        this.machines = machines;
        this.catalogue = catalogue;
        this.clauses = clauses;
        this.unfolds = unfolds;
        this.log = log;
    }

    public Map<String, Violation> violations() { return Map.copyOf(violations); }
    /** Label gaps of the last labelled hypothesis plus every unestablished candidate so far. */
    public Map<String, String> inconclusive() {
        Map<String, String> all = new LinkedHashMap<>(labelGaps);
        all.putAll(candidateGaps);
        return Map.copyOf(all);
    }
    public Set<String> inadequateMachines() { return Set.copyOf(inadequateMachines); }

    public List<Finding> findings() {
        List<Finding> findings = new ArrayList<>();
        for (PropertySpec spec : catalogue) {
            Violation v = violations.get(spec.monitorName());
            if (v == null) continue;
            findings.add(new Finding(spec.monitorName(), spec.propertyId(), spec.klass(), spec.specRef(),
                    v.formula(), v.inputs().asList(), v.outputs().asList(), v.reproduced(), "readout safety clause",
                    v.reproduced() ? Finding.Evidence.REPRODUCED : Finding.Evidence.OBSERVED,
                    Finding.Impact.NOT_ASSESSED, v.reproduced() ? Finding.Reproduction.MATCHED : Finding.Reproduction.DIFFERED,
                    v.replayOutputs().asList(), v.observations()));
        }
        return findings;
    }

    public Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("hypotheses_checked", hypothesesChecked);
        m.put("clauses_checked", clausesChecked);
        m.put("lassos_validated", lassosValidated);
        m.put("hypothesis_counterexamples", hypothesisCounterexamples);
        m.put("queries", queries);
        m.put("inconclusive", inconclusive());
        m.put("inadequate_machines", List.copyOf(inadequateMachines));
        m.put("scope", "finite safety clauses; no liveness or readout-sufficiency proof");
        Map<String, Object> v = new LinkedHashMap<>();
        violations.forEach((k, x) -> v.put(k, x.toJson()));
        m.put("violated", v);
        return m;
    }

    private Map<String, String> machineLabels(Map<String, String> observed) {
        Map<String, String> labels = new LinkedHashMap<>();
        machines.forEach((name, mapping) -> {
            String value = mapping.stateOf(observed);
            if (value != null) labels.put(name, value);
        });
        return Map.copyOf(labels);
    }

    /** Checks representative labels against one-step extensions; consistency is not a sufficiency proof. */
    public <S, T> StateLabels label(MealyMachine<S, String, T, String> h, Collection<String> inputs) {
        List<S> states = new ArrayList<>(h.getStates());
        Map<S, List<String>> access = StateLabels.accessSequences(h, inputs);
        Map<Integer, Map<String, String>> labels = new LinkedHashMap<>();
        inadequateMachines.clear();
        labelGaps.clear();
        for (S s : states) {
            List<String> seq = access.get(s);
            if (seq == null) continue;
            Run r = run(Word.fromList(seq));
            Map<String, String> actual = machineLabels(r.observations().getLast());
            labels.put(states.indexOf(s), actual);
            for (String machine : machines.keySet()) {
                if (!actual.containsKey(machine)) inadequateMachines.add(machine);
            }
            if (!h.computeOutput(seq).equals(r.outputs())) inadequateMachines.addAll(machines.keySet());
        }
        for (S s : states) {
            if (!access.containsKey(s)) continue;
            for (String input : inputs) {
                Word<String> word = Word.fromList(access.get(s)).append(input);
                Run r = run(word);
                Map<String, String> actual = machineLabels(r.observations().getLast());
                Map<String, String> expected = labels.getOrDefault(states.indexOf(h.getSuccessor(s, input)), Map.of());
                for (String machine : machines.keySet()) {
                    if (!actual.containsKey(machine) || !actual.get(machine).equals(expected.get(machine))) {
                        inadequateMachines.add(machine);
                    }
                }
                if (!h.computeOutput(word).equals(r.outputs())) inadequateMachines.addAll(machines.keySet());
            }
        }
        clauses.forEach((monitor, cs) -> {
            if (cs.stream().anyMatch(c -> c.when().keySet().stream().anyMatch(inadequateMachines::contains)
                    || c.then().keySet().stream().anyMatch(inadequateMachines::contains))) {
                labelGaps.put(monitor, "missing or inconsistent representative state labels: " + inadequateMachines);
            }
        });
        return new StateLabels(Map.copyOf(labels), List.copyOf(machines.keySet()));
    }

    private record Run(Word<String> outputs, List<Map<String, String>> observations) {}

    private Run run(Word<String> word) {
        queries++;
        WordBuilder<String> outputs = new WordBuilder<>(word.length());
        List<Map<String, String>> seen = new ArrayList<>();
        sul.pre();
        try {
            seen.add(Map.copyOf(readouts.readout()));
            for (String input : word) {
                outputs.add(sul.step(input));
                seen.add(Map.copyOf(readouts.readout()));
            }
            return new Run(outputs.toWord(), List.copyOf(seen));
        } finally {
            sul.post();
        }
    }

    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hypothesis,
                                                                 Collection<? extends String> inputs) {
        List<String> ins = List.copyOf(inputs);
        Set<String> alphabet = Set.copyOf(ins);
        hypothesesChecked++;
        StateLabels labels = label(hypothesis, ins);
        ReadoutLtsmin mc = new ReadoutLtsmin(labels);
        LtsminRenderer renderer = new LtsminRenderer(hypothesis, ins, labels);
        for (PropertySpec spec : catalogue) {
            String name = spec.monitorName();
            if (violations.containsKey(name) || !spec.applicable(alphabet)) continue;
            for (LtsminClause clause : clauses.getOrDefault(name, List.of())) {
                if (!renderer.missingMachines(clause).isEmpty()) continue;
                String formula = renderer.render(clause);
                if (formula == null) continue;
                clausesChecked++;
                MealyLasso<String, String> lasso = mc.findCounterExample(hypothesis, ins, formula);
                if (lasso == null) continue;
                DefaultQuery<String, Word<String>> ce = validate(hypothesis, name, formula, clause, lasso.getPrefix(), lasso.getLoop());
                if (ce != null) {
                    hypothesisCounterexamples++;
                    return ce;
                }
                if (violations.containsKey(name)) break;
            }
        }
        return null;
    }

    DefaultQuery<String, Word<String>> validate(MealyMachine<?, String, ?, String> h, String monitor, String formula,
                                                LtsminClause clause, Word<String> prefix, Word<String> loop) {
        lassosValidated++;
        WordBuilder<String> wb = new WordBuilder<>(prefix);
        for (int i = 0; i < Math.max(1, unfolds); i++) wb.append(loop);
        Word<String> word = wb.toWord();
        Run actual = run(word);
        Word<String> expected = h.computeOutput(word);
        DefaultQuery<String, Word<String>> counterexample = null;
        int bad = -1;
        for (int k = 0; k < word.length(); k++) {
            String output = actual.outputs().getSymbol(k);
            if (PropertySpec.isLostOutput(output)) break;
            if (counterexample == null && !expected.getSymbol(k).equals(output)) {
                counterexample = new DefaultQuery<>(word.prefix(k + 1));
                counterexample.answer(actual.outputs().prefix(k + 1));
            }
            Verdict verdict = clause.evaluate(machineLabels(actual.observations().get(k)), word.getSymbol(k), output,
                    machineLabels(actual.observations().get(k + 1)));
            if (bad < 0 && verdict == Verdict.VIOLATED) bad = k;
        }
        if (bad < 0) {
            candidateGaps.put(monitor, "model candidate not established by actual before/after observations");
            return counterexample;
        }
        Word<String> witness = word.prefix(bad + 1);
        List<Map<String, String>> observations = List.copyOf(actual.observations().subList(0, bad + 2));
        Run replay = run(witness);
        boolean reproduced = actual.outputs().prefix(bad + 1).equals(replay.outputs())
                && observations.equals(replay.observations())
                && clause.evaluate(machineLabels(replay.observations().get(bad)), witness.lastSymbol(), replay.outputs().lastSymbol(),
                        machineLabels(replay.observations().get(bad + 1))) == Verdict.VIOLATED;
        violations.put(monitor, new Violation(monitor, formula, witness, actual.outputs().prefix(bad + 1), h.size(),
                observations, replay.outputs(), replay.observations(), reproduced));
        if (reproduced) candidateGaps.remove(monitor);
        else candidateGaps.put(monitor, "observed safety violation did not repeat on fresh execution");
        log.println("[sound-bbc] " + monitor + ": actual safety violation " + (reproduced ? "reproduced" : "observed, not reproduced"));
        return counterexample;
    }
}
