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
 */
public final class EqOracleFactory {

    private EqOracleFactory() {}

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
            case "random-wp":
            case "randomwp":
                return new MealyRandomWpMethodEQOracle<>(mq, c.minLength, c.expectedLength, c.bound, random, 1);
            case "random-walk":
            case "randomwalk":
                return new RandomWalkEQOracle<>(sul, c.resetProbability, c.bound, true, random);
            default:
                throw new IllegalArgumentException("unknown equivalence oracle '" + c.eqOracle
                        + "' (wmethod|wpmethod|random-wp|random-walk)");
        }
    }
}
