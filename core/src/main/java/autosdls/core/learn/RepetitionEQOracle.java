package autosdls.core.learn;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import autosdls.core.stress.RepetitionOracle;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/** Replays stress divergences through uncached queries before refining the learner. */
public final class RepetitionEQOracle implements MealyEquivalenceOracle<String, String> {

    private final SUL<String, String> sul;
    private final MealyMembershipOracle<String, String> fresh;
    private final int repetitions;
    private int counterexamples;

    public RepetitionEQOracle(SUL<String, String> sul, MealyMembershipOracle<String, String> fresh, int repetitions) {
        if (repetitions < 1) throw new IllegalArgumentException("repetitions must be >= 1");
        this.sul = sul;
        this.fresh = fresh;
        this.repetitions = repetitions;
    }

    public int counterexamples() { return counterexamples; }

    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hypothesis,
                                                                Collection<? extends String> inputs) {
        List<String> ins = List.copyOf(inputs);
        for (String continuation : ins) {
            RepetitionOracle.Result result = RepetitionOracle.run(hypothesis, ins, sul,
                    RepetitionOracle.Options.all(repetitions), List.of(continuation), System.err);
            // A drifted access sequence is a word on which the hypothesis is wrong. Replayed twice
            // through the uncached SUT, a stable answer is an ordinary counterexample; only an
            // unstable one is the non-determinism the run must not paper over.
            for (List<String> drift : result.driftWords()) {
                Word<String> word = Word.fromList(drift);
                DefaultQuery<String, Word<String>> first = new DefaultQuery<>(word);
                DefaultQuery<String, Word<String>> second = new DefaultQuery<>(word);
                fresh.processQueries(List.of(first, second));
                if (!first.getOutput().equals(second.getOutput())
                        || first.getOutput().equals(hypothesis.computeOutput(word))) {
                    throw new IllegalStateException("repetition probe could not replay a model access sequence: " + word);
                }
                counterexamples++;
                return first;
            }
            if (result.statesSkippedDrift() > 0) {
                throw new IllegalStateException("repetition probe could not replay a model access sequence");
            }
            for (RepetitionOracle.Divergence d : result.divergences()) {
                List<String> symbols = new ArrayList<>(d.access());
                for (int i = 0; i < d.repetitions(); i++) symbols.add(d.input());
                symbols.addAll(d.continuation());
                Word<String> word = Word.fromList(symbols);
                DefaultQuery<String, Word<String>> first = new DefaultQuery<>(word);
                DefaultQuery<String, Word<String>> second = new DefaultQuery<>(word);
                fresh.processQueries(List.of(first, second));
                if (!first.getOutput().equals(second.getOutput())
                        || !first.getOutput().lastSymbol().equals(d.got())) {
                    throw new IllegalStateException("non-reproducible repetition divergence on " + word);
                }
                if (!first.getOutput().equals(hypothesis.computeOutput(word))) {
                    counterexamples++;
                    return first;
                }
            }
        }
        return null;
    }
}
