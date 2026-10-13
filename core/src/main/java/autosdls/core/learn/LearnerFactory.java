package autosdls.core.learn;

import java.util.Random;

import de.learnlib.acex.AcexAnalyzers;
import de.learnlib.algorithm.LearningAlgorithm.MealyLearner;
import de.learnlib.algorithm.adt.learner.ADTLearnerBuilder;
import de.learnlib.algorithm.kv.mealy.KearnsVaziraniMealyBuilder;
import de.learnlib.algorithm.lsharp.LSharpMealyBuilder;
import de.learnlib.algorithm.lstar.mealy.ExtensibleLStarMealyBuilder;
import de.learnlib.algorithm.ttt.mealy.TTTLearnerMealyBuilder;
import de.learnlib.oracle.AdaptiveMembershipOracle;
import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import net.automatalib.alphabet.Alphabet;

/**
 * The inference algorithm is a config value, not architecture (architecture.md §6). Names match
 * {@code run.yaml learner:}. L# and ADT drive the SUL adaptively and bypass the query cache;
 * the others go through it.
 */
public final class LearnerFactory {

    private LearnerFactory() {}

    public static MealyLearner<String, String> create(String name, Alphabet<String> alphabet,
                                                      MealyMembershipOracle<String, String> cached,
                                                      AdaptiveMembershipOracle<String, String> adaptive,
                                                      Random random) {
        switch (name.toLowerCase()) {
            case "ttt":
                return new TTTLearnerMealyBuilder<String, String>()
                        .withAlphabet(alphabet).withOracle(cached)
                        .withAnalyzer(AcexAnalyzers.BINARY_SEARCH_FWD).create();
            case "kv":
            case "kearns-vazirani":
                // The algorithm the AALpy prototype used (run_KV, cex_processing="rs").
                return new KearnsVaziraniMealyBuilder<String, String>()
                        .withAlphabet(alphabet).withOracle(cached)
                        .withCounterexampleAnalyzer(AcexAnalyzers.BINARY_SEARCH_FWD).create();
            case "lstar":
                return new ExtensibleLStarMealyBuilder<String, String>()
                        .withAlphabet(alphabet).withOracle(cached).create();
            case "lsharp":
            case "l#":
                return new LSharpMealyBuilder<String, String>()
                        .withAlphabet(alphabet).withOracle(adaptive).withRandom(random).create();
            case "adt":
                return new ADTLearnerBuilder<String, String>()
                        .withAlphabet(alphabet).withOracle(adaptive).create();
            default:
                throw new IllegalArgumentException("unknown learner '" + name + "' (ttt|lsharp|adt|kv|lstar)");
        }
    }
}
