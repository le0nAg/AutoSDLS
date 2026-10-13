package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.oracle.membership.SULOracle;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RepetitionEQOracleTest {

    @TempDir
    Path tmp;

    private static CompactMealy<String, String> hiddenCounter() {
        var m = new CompactMealy<String, String>(Alphabets.fromList(List.of("tick", "probe")));
        m.addInitialState();
        for (int i = 1; i <= 8; i++) m.addState();
        for (int i = 0; i <= 8; i++) {
            m.addTransition(i, "tick", Math.min(i + 1, 8), "OK");
            m.addTransition(i, "probe", i, i == 8 ? "ERROR" : "OK");
        }
        return m;
    }

    private static CompactMealy<String, String> merged() {
        var m = new CompactMealy<String, String>(hiddenCounter().getInputAlphabet());
        int q = m.addInitialState();
        m.addTransition(q, "tick", q, "OK");
        m.addTransition(q, "probe", q, "OK");
        return m;
    }

    @Test
    void continuationExposesHiddenStateAndIsReplayed() {
        var sim = new MealySimulatorSUL<>(hiddenCounter());
        var oracle = new RepetitionEQOracle(sim, new SULOracle<>(sim), 8);
        var ce = oracle.findCounterExample(merged(), List.of("tick", "probe"));
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("tick", "tick", "tick", "tick", "tick", "tick", "tick", "tick", "probe"), ce.getInput());
        assertEquals("ERROR", ce.getOutput().lastSymbol());
        assertEquals(1, oracle.counterexamples());
        assertNull(oracle.findCounterExample(hiddenCounter(), List.of("tick", "probe")));
    }

    @Test
    void unstableReplayCannotBecomeAConformancePass() {
        var sim = new MealySimulatorSUL<>(hiddenCounter());
        var clean = new MealySimulatorSUL<>(merged());
        var oracle = new RepetitionEQOracle(sim, new SULOracle<>(clean), 8);
        assertThrows(IllegalStateException.class, () -> oracle.findCounterExample(merged(), List.of("tick", "probe")));
    }

    @Test
    void configEnablesRefinementBeyondTheSmallStateBound() throws Exception {
        Path config = tmp.resolve("run.yaml");
        Files.writeString(config, "equivalence:\n  max_states: 1\n  repetitions: 8\n");
        RunConfig c = RunConfig.load(config);
        c.properties = tmp.resolve("no-properties");
        var alphabet = new LearnAlphabet(List.of("tick", "probe"), List.of("OK", "ERROR"), List.of(), Map.of(), Map.of());
        var actual = hiddenCounter();
        var result = LearnRun.learn(new MealySimulatorSUL<>(actual), null, alphabet, Map.of(), c, tmp.resolve("enabled"), "m", Map.of());
        assertEquals(9, result.model().size());
        assertTrue(((Number) result.stats().get("repetition_counterexamples")).intValue() > 0);
        assertEquals(8, ((Map<?, ?>) result.stats().get("config")).get("repetitions"));

        c.repetitions = 0;
        var baseline = LearnRun.learn(new MealySimulatorSUL<>(actual), null, alphabet, Map.of(), c, tmp.resolve("disabled"), "m", Map.of());
        assertEquals(1, baseline.model().size());
    }
}
