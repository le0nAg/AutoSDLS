package autosdls.core.learn;

import java.util.Random;

import autosdls.core.config.RunConfig;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.oracle.equivalence.MealyRandomWpMethodEQOracle;
import de.learnlib.oracle.equivalence.MealyWMethodEQOracle;
import de.learnlib.oracle.equivalence.MealyWpMethodEQOracle;
import de.learnlib.oracle.equivalence.mealy.RandomWalkEQOracle;
import de.learnlib.sul.SUL;

/**
 * The conformance tester (T1) doubles as the equivalence oracle. {@code wmethod} with a state
 * bound gives the completeness statement the AALpy prototype relied on ("no counterexample up to
 * {@code max_states}"); the random oracles are for large alphabets where that is unaffordable.
 * {@code random-wp+wpmethod} is the certify step of the stabilise-then-certify campaign
 * (catalogue/attacks.md): random-Wp finds the cheap counterexamples, and only when it finds none
 * does Wp run, so Wp's depth {@code max(1, max_states - |hyp|)} is paid on a hypothesis that is
 * already near its final size instead of on the first 1-state one. The completeness statement is
 * Wp's: the run ends only when Wp at {@code max_states} found no counterexample.
 */
public final class EqOracleFactory {

    private EqOracleFactory() {}

    /** Oracles whose silence is a bounded completeness statement (no counterexample up to max_states). */
    public static boolean isBounded(String eqOracle) {
        return "wmethod".equals(eqOracle) || "wpmethod".equals(eqOracle) || "random-wp+wpmethod".equals(eqOracle);
    }

    public static MealyEquivalenceOracle<String, String> create(RunConfig c,
                                                                MealyMembershipOracle<String, String> mq,
                                                                SUL<String, String> sul,
                                                                Random random) {
        switch (c.eqOracle.toLowerCase()) {
            case "wmethod":
                // (lookahead, expectedSize): LearnLib explores depth max(lookahead, expectedSize - |hyp|),
                // which is exactly AALpy's WMethodEqOracle(max_number_of_states = expectedSize).
                return new MealyWMethodEQOracle<>(mq, 1, c.maxStates);
            case "wpmethod":
                return new MealyWpMethodEQOracle<>(mq, 1, c.maxStates);
            case "random-wp+wpmethod": {
                MealyEquivalenceOracle<String, String> cheap =
                        new MealyRandomWpMethodEQOracle<>(mq, c.minLength, c.expectedLength, c.bound, random, 1);
                MealyEquivalenceOracle<String, String> complete = new MealyWpMethodEQOracle<>(mq, 1, c.maxStates);
                return (hyp, inputs) -> {
                    var ce = cheap.findCounterExample(hyp, inputs);
                    return ce != null ? ce : complete.findCounterExample(hyp, inputs);
                };
            }
            case "random-wp":
            case "randomwp":
                return new MealyRandomWpMethodEQOracle<>(mq, c.minLength, c.expectedLength, c.bound, random, 1);
            case "random-walk":
            case "randomwalk":
                return new RandomWalkEQOracle<>(sul, c.resetProbability, c.bound, true, random);
            default:
                throw new IllegalArgumentException("unknown equivalence oracle '" + c.eqOracle
                        + "' (wmethod|wpmethod|random-wp+wpmethod|random-wp|random-walk)");
        }
    }
}
