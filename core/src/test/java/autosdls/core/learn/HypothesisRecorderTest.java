package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterException;
import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.sul.SUL;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HypothesisRecorderTest {

    @TempDir
    Path tmp;

    /** tick^8 then probe answers ERROR: refined only by the repetition oracle, over several hypotheses. */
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

    /** A SUT whose adapter dies for good once a query has ticked {@code limit} times. */
    private static SUL<String, String> dyingAfter(int limit) {
        var sim = new MealySimulatorSUL<>(hiddenCounter());
        return new SUL<>() {
            int ticks;

            @Override public void pre() { ticks = 0; sim.pre(); }
            @Override public void post() { sim.post(); }

            @Override
            public String step(String in) {
                if ("tick".equals(in) && ++ticks >= limit) throw new AdapterException("RESET: adapter process died");
                return sim.step(in);
            }
        };
    }

    private RunConfig config() throws Exception {
        Path yaml = tmp.resolve("run.yaml");
        Files.writeString(yaml, "equivalence:\n  max_states: 1\n  repetitions: 8\n");
        RunConfig c = RunConfig.load(yaml);
        c.properties = tmp.resolve("no-properties");
        return c;
    }

    private static LearnAlphabet alphabet() {
        return new LearnAlphabet(List.of("tick", "probe"), List.of("OK", "ERROR"), List.of(), Map.of(), Map.of());
    }

    @Test
    void everyHypothesisIsWritten() throws Exception {
        var result = LearnRun.learn(new MealySimulatorSUL<>(hiddenCounter()), null, alphabet(), Map.of(), config(),
                tmp.resolve("ok"), "m", Map.of());
        int n = ((Number) result.stats().get("hypotheses")).intValue();
        assertTrue(n >= 2, "the repetition oracle refines at least once");
        for (int i = 1; i <= n; i++) assertTrue(Files.exists(tmp.resolve("ok/hypotheses/m_H" + i + ".dot")));
        assertTrue(Files.readString(tmp.resolve("ok/hypotheses/hypotheses.json")).contains("\"states\" : 9"));
        assertFalse(result.stats().containsKey("partial_model"));
    }

    @Test
    void adapterDeathAfterAHypothesisYieldsAPartialModel() throws Exception {
        var result = LearnRun.learn(dyingAfter(5), null, alphabet(), Map.of(), config(), tmp.resolve("dead"), "m", Map.of());
        assertEquals(1, result.model().size()); // H1: the counter was never seen
        assertEquals(true, result.stats().get("partial_model"));
        assertEquals("ADAPTER_ABORTED", ((Map<?, ?>) result.stats().get("run_outcome")).get("termination"));
        assertTrue(Files.exists(tmp.resolve("dead/m.dot")));
        assertTrue(Files.exists(tmp.resolve("dead/hypotheses/m_H1.dot")));
    }
}
