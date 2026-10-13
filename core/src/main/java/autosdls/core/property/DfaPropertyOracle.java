package autosdls.core.property;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

import de.learnlib.oracle.MembershipOracle;
import de.learnlib.oracle.PropertyOracle;
import de.learnlib.query.DefaultQuery;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * One monitor as a LearnLib {@link PropertyOracle}: black-box checking step by step.
 * <ul>
 * <li>{@link #disprove}: model-check the hypothesis ({@link ProductSearch}), replay every shortest
 *     witness on the SUT; if the SUT answers as the hypothesis predicted, the property is disproved
 *     <em>on the SUT</em> — the witness is a finding, and the oracle retires
 *     ({@link #isDisproved()} makes {@link #findCounterExample} return {@code null} from then on).</li>
 * <li>{@link #doFindCounterExample}: a witness on which the SUT disagrees with the hypothesis is
 *     not evidence about the property, but it is a counterexample to the hypothesis: it goes back
 *     to the learner, which refines the model exactly where the property looks.</li>
 * </ul>
 * {@code unless_violated} edges take their verdicts from {@code violatedNow}: the sibling
 * {@code .r} oracles that are already {@link #isDisproved() disproved} — SUT-confirmed, so on
 * the final model this is the two-pass rule of {@link PropertyChecker}.
 */
public final class DfaPropertyOracle implements PropertyOracle.MealyPropertyOracle<String, String, PropertySpec> {

    private final PropertySpec spec;
    private final MembershipOracle<String, Word<String>> sul;
    private final Set<String> outputs;
    private final String initialOverride;
    private final Supplier<Set<String>> violatedNow;

    private DefaultQuery<String, Word<String>> counterExample;
    private Finding finding;
    private int disprovedAtHypothesisSize = -1;
    private int hypothesisCounterexamples;
    private int hypothesesChecked;

    public DfaPropertyOracle(PropertySpec spec, MembershipOracle<String, Word<String>> sul, Set<String> outputs,
                             String initialOverride, Supplier<Set<String>> violatedNow) {
        this.spec = spec;
        this.sul = sul;
        this.outputs = PropertyChecker.withSinks(outputs);
        this.initialOverride = initialOverride;
        this.violatedNow = violatedNow;
    }

    private record Analysis(List<ProductSearch.Witness> witnesses, List<DefaultQuery<String, Word<String>>> answers) {}

    private Analysis analyse(MealyMachine<?, String, ?, String> hypothesis, Collection<? extends String> inputs) {
        List<String> ins = List.copyOf(inputs);
        MonitorDfa dfa = MonitorDfa.compile(spec, initialOverride, violatedNow.get(), ins, outputs);
        List<ProductSearch.Witness> witnesses = ProductSearch.search(hypothesis, ins, dfa);
        List<DefaultQuery<String, Word<String>>> answers = new ArrayList<>(witnesses.size());
        for (ProductSearch.Witness w : witnesses) {
            DefaultQuery<String, Word<String>> q = new DefaultQuery<>(w.inputs());
            sul.processQuery(q);
            answers.add(q);
        }
        hypothesesChecked++;
        return new Analysis(witnesses, answers);
    }

    private DefaultQuery<String, Word<String>> disprove(Analysis a, MealyMachine<?, String, ?, String> hypothesis) {
        for (int i = 0; i < a.witnesses().size(); i++) {
            ProductSearch.Witness w = a.witnesses().get(i);
            DefaultQuery<String, Word<String>> q = a.answers().get(i);
            if (w.outputs().equals(q.getOutput())) {
                counterExample = q;
                // one actual execution agreed with the model: an observation; a second, independent
                // execution (LearnRun.confirm) is what upgrades it to REPRODUCED
                finding = Finding.of(spec, w, false).observed();
                disprovedAtHypothesisSize = hypothesis.size();
                return q;
            }
        }
        return null;
    }

    private DefaultQuery<String, Word<String>> hypothesisCounterexample(Analysis a, MealyMachine<?, String, ?, String> hypothesis) {
        for (DefaultQuery<String, Word<String>> q : a.answers()) {
            if (!hypothesis.computeOutput(q.getInput()).equals(q.getOutput())) {
                hypothesisCounterexamples++;
                return q;
            }
        }
        return null;
    }

    @Override
    public DefaultQuery<String, Word<String>> disprove(MealyMachine<?, String, ?, String> hypothesis, Collection<? extends String> inputs) {
        if (!spec.applicable(List.copyOf(inputs))) {
            return null;
        }
        return disprove(analyse(hypothesis, inputs), hypothesis);
    }

    @Override
    public DefaultQuery<String, Word<String>> doFindCounterExample(MealyMachine<?, String, ?, String> hypothesis, Collection<? extends String> inputs) {
        if (!spec.applicable(List.copyOf(inputs))) {
            return null;
        }
        return hypothesisCounterexample(analyse(hypothesis, inputs), hypothesis);
    }

    /** The interface default, with one product search and one replay per hypothesis instead of two. */
    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hypothesis, Collection<? extends String> inputs) {
        if (isDisproved() || !spec.applicable(List.copyOf(inputs))) {
            return null;
        }
        Analysis a = analyse(hypothesis, inputs);
        if (disprove(a, hypothesis) != null) {
            return null;
        }
        return hypothesisCounterexample(a, hypothesis);
    }

    @Override
    public PropertySpec getProperty() {
        return spec;
    }

    @Override
    public DefaultQuery<String, Word<String>> getCounterExample() {
        return counterExample;
    }

    /** The finding observed on the SUT ({@code Evidence.OBSERVED}), once {@link #isDisproved()}. */
    public Finding finding() {
        return finding;
    }

    /** Number of states of the hypothesis on which the property was disproved, or -1. */
    public int disprovedAtHypothesisSize() {
        return disprovedAtHypothesisSize;
    }

    /** Spurious witnesses handed to the learner as counterexamples. */
    public int hypothesisCounterexamples() {
        return hypothesisCounterexamples;
    }

    public int hypothesesChecked() {
        return hypothesesChecked;
    }

    @Override
    public String toString() {
        return "DfaPropertyOracle[" + spec.monitorName() + (isDisproved() ? ", disproved" : "") + "]";
    }
}
