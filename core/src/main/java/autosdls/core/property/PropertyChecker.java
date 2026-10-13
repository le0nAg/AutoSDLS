package autosdls.core.property;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import net.automatalib.automaton.transducer.MealyMachine;

/**
 * The checker on a static subject (a hypothesis or a final model): every applicable monitor is
 * compiled and searched, in two passes — all non-effect monitors first, then the {@code .e}
 * monitors with pass-1's violated set for their {@code unless_violated} edges. This is
 * {@code main()} of {@code scripts/check-properties.py}; that script's verdict table on the
 * learned CryptoLib models is this class's acceptance test.
 */
public final class PropertyChecker {

    private PropertyChecker() {}

    /**
     * @param model            the subject
     * @param inputs           the run's input alphabet (decides applicability and the search)
     * @param outputs          the run's output alphabet; {@code NO_RESPONSE}/{@code REFUSED} are added
     * @param catalogue        the monitors to check
     * @param initialOverrides adapter-declared initial state per {@code machine}
     */
    public static CheckReport check(MealyMachine<?, String, ?, String> model, Collection<String> inputs,
                                    Collection<String> outputs, Collection<PropertySpec> catalogue,
                                    Map<String, String> initialOverrides) {
        Set<String> outs = withSinks(outputs);
        CheckReport report = new CheckReport();
        List<PropertySpec> ordered = PropertyCatalogue.twoPassOrder(catalogue);
        Set<String> violated = new HashSet<>();
        for (int pass = 1; pass <= 2; pass++) {
            for (PropertySpec spec : ordered) {
                if ((pass == 1) == spec.isEffectVariant()) {
                    continue;
                }
                if (!spec.applicable(inputs)) {
                    report.put(spec.monitorName(), Verdict.NOT_APPLICABLE, List.of());
                    continue;
                }
                MonitorDfa dfa = MonitorDfa.compile(spec, initialOverrides.get(spec.machine()), violated, inputs, outs);
                List<Finding> findings = new ArrayList<>();
                for (ProductSearch.Witness w : ProductSearch.search(model, inputs, dfa)) {
                    findings.add(Finding.of(spec, w, false));
                }
                report.put(spec.monitorName(), findings.isEmpty() ? Verdict.HOLDS : Verdict.VIOLATED, findings);
            }
            violated = new HashSet<>(report.violated());
        }
        return report;
    }

    /** Output symbols a model actually emits, plus the two sinks — the finite {@code O} the DFA needs. */
    public static <S, T> Set<String> outputsOf(MealyMachine<S, String, T, String> model, Collection<String> inputs) {
        Set<String> seen = new TreeSet<>();
        for (S s : model.getStates()) {
            for (String i : inputs) {
                T t = model.getTransition(s, i);
                if (t != null) {
                    seen.add(model.getTransitionOutput(t));
                }
            }
        }
        return withSinks(seen);
    }

    public static Set<String> withSinks(Collection<String> outputs) {
        Set<String> outs = new TreeSet<>(outputs);
        outs.addAll(PropertySpec.LOST_OUTPUTS);
        return outs;
    }
}
