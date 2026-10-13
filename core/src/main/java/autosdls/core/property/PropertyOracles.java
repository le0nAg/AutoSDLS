package autosdls.core.property;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import de.learnlib.filter.statistic.oracle.CounterOracle;
import de.learnlib.oracle.MembershipOracle;
import net.automatalib.word.Word;

/**
 * Builds the property oracles of a run: one {@link DfaPropertyOracle} per applicable monitor, in
 * two-pass order, the {@code .e} oracles reading their {@code unless_violated} verdicts from the
 * sibling oracles. The replay oracle is counted so the cost of black-box checking is measurable.
 */
public final class PropertyOracles {

    public record Built(List<DfaPropertyOracle> oracles, List<PropertySpec> notApplicable,
                        CounterOracle<String, Word<String>> replays) {

        public Set<String> disproved() {
            return violatedNames(oracles);
        }

        public boolean anyDisproved() {
            return oracles.stream().anyMatch(DfaPropertyOracle::isDisproved);
        }

        public List<Finding> findings() {
            List<Finding> out = new ArrayList<>();
            for (DfaPropertyOracle o : oracles) {
                if (o.isDisproved()) {
                    out.add(o.finding());
                }
            }
            return out;
        }

        /** For {@code _info.json}: replay cost and, per disproved monitor, the hypothesis size that exposed it. */
        public Map<String, Object> stats() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("monitors", oracles.size());
            m.put("not_applicable", notApplicable.stream().map(PropertySpec::monitorName).toList());
            m.put("replay_queries", replays.getQueryCounter().getCount());
            m.put("replay_symbols", replays.getSymbolCounter().getCount());
            m.put("hypothesis_counterexamples", oracles.stream().mapToInt(DfaPropertyOracle::hypothesisCounterexamples).sum());
            Map<String, Object> d = new LinkedHashMap<>();
            for (DfaPropertyOracle o : oracles) {
                if (o.isDisproved()) {
                    Map<String, Object> e = new LinkedHashMap<>();
                    e.put("hypothesis_states", o.disprovedAtHypothesisSize());
                    e.put("witness", o.finding().trace());
                    d.put(o.getProperty().monitorName(), e);
                }
            }
            m.put("disproved", d);
            return m;
        }
    }

    private PropertyOracles() {}

    public static Built build(Collection<PropertySpec> catalogue, Collection<String> runInputs,
                              Collection<String> outputs, Map<String, String> initialStates,
                              MembershipOracle<String, Word<String>> sul) {
        CounterOracle<String, Word<String>> counted = new CounterOracle<>(sul);
        Set<String> outs = PropertyChecker.withSinks(outputs);
        List<DfaPropertyOracle> oracles = new ArrayList<>();
        List<PropertySpec> notApplicable = new ArrayList<>();
        for (PropertySpec spec : PropertyCatalogue.twoPassOrder(catalogue)) {
            if (!spec.applicable(runInputs)) {
                notApplicable.add(spec);
                continue;
            }
            oracles.add(new DfaPropertyOracle(spec, counted, outs, initialStates.get(spec.machine()),
                    () -> violatedNames(oracles)));
        }
        return new Built(List.copyOf(oracles), List.copyOf(notApplicable), counted);
    }

    static Set<String> violatedNames(List<DfaPropertyOracle> oracles) {
        Set<String> out = new TreeSet<>();
        for (DfaPropertyOracle o : oracles) {
            if (o.isDisproved()) {
                out.add(o.getProperty().monitorName());
            }
        }
        return out;
    }
}
