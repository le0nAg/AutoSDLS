package autosdls.core.explore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The portfolio inside the learning loop: every refinement gets a fresh context and new probes. */
class ExplorationLearnTest {

    @TempDir
    Path tmp;

    private static final List<String> INPUTS = List.of("tick", "probe");

    /** Counter 0..8 advanced by tick; probe fails at 8 (the RepetitionEQOracleTest fixture). */
    private static CompactMealy<String, String> hiddenCounter() {
        Object[][] ts = new Object[18][];
        for (int i = 0; i <= 8; i++) {
            ts[2 * i] = Fixtures.t(i, "tick", Math.min(i + 1, 8), "OK");
            ts[2 * i + 1] = Fixtures.t(i, "probe", i, i == 8 ? "ERROR" : "OK");
        }
        return Fixtures.mealy(INPUTS, 9, ts);
    }

    private RunConfig config(String extra) throws Exception {
        Path f = tmp.resolve("run.yaml");
        Files.writeString(f, "equivalence:\n  max_states: 1\n" + extra);
        RunConfig c = RunConfig.load(f);
        c.properties = tmp.resolve("no-properties");
        return c;
    }

    @Test
    void refinementsRebuildTheContextAndReachTheExactModel() throws Exception {
        // neighbour and sampled checkpoints make the 9-state round's bounded suite larger than the 50k default
        RunConfig c = config("exploration:\n  enabled: true\n  budget: {per_hypothesis_symbols: 200000, total_symbols: 1000000}\n");
        var alphabet = new LearnAlphabet(INPUTS, List.of("OK", "ERROR"), List.of(), Map.of(), Map.of());
        CompactMealy<String, String> actual = hiddenCounter();
        Path out = tmp.resolve("run");
        var result = LearnRun.learn(new MealySimulatorSUL<>(actual), null, alphabet, Map.of(), c, out, "m", Map.of());

        assertNull(Automata.findSeparatingWord(result.model(), actual, INPUTS), "learned model differs from the reference");
        Map<?, ?> x = (Map<?, ?>) result.stats().get("exploration");
        assertTrue(((Number) x.get("counterexamples")).intValue() > 0);
        assertEquals(0, ((Number) x.get("unresolved")).intValue());
        assertEquals(Boolean.TRUE, x.get("final_round_completed"), String.valueOf(((List<?>) x.get("rounds")).getLast()));
        List<?> rounds = (List<?>) x.get("rounds");
        assertEquals(((Number) result.stats().get("hypotheses")).intValue(), rounds.size());
        // each round's hypothesis id names a hypothesis file on disk
        for (Object r : rounds) {
            Object h = ((Map<?, ?>) r).get("hypothesis");
            assertTrue(Files.exists(out.resolve("hypotheses/m_H" + h + ".dot")), "missing H" + h);
        }
        Map<?, ?> outcome = (Map<?, ?>) result.stats().get("run_outcome");
        assertEquals(0, ((Map<?, ?>) outcome.get("exploration")).get("unresolved"));

        EvidenceReader.Records ex = EvidenceReader.read(out.resolve("exploration/m_executions.jsonl"));
        EvidenceReader.Records ces = EvidenceReader.read(out.resolve("exploration/m_counterexamples.jsonl"));
        assertFalse(ex.records().isEmpty());
        assertTrue(ces.records().stream().allMatch(r -> "REPRODUCED".equals(r.get("outcome"))));
        assertTrue(Files.readString(out.resolve("m_report.md")).contains("## Exploration"));
        assertFalse(Files.list(out.resolve("hypotheses")).anyMatch(p -> p.toString().endsWith(".tmp")));
    }

    @Test
    void disabledByDefaultLeavesTheRunUnchanged() throws Exception {
        RunConfig c = config("");
        var alphabet = new LearnAlphabet(INPUTS, List.of("OK", "ERROR"), List.of(), Map.of(), Map.of());
        Path out = tmp.resolve("plain");
        var result = LearnRun.learn(new MealySimulatorSUL<>(hiddenCounter()), null, alphabet, Map.of(), c, out, "m", Map.of());
        assertEquals(1, result.model().size());
        assertFalse(result.stats().containsKey("exploration"));
        assertFalse(Files.exists(out.resolve("exploration")));
        assertFalse(((Map<?, ?>) result.stats().get("run_outcome")).containsKey("exploration"));
    }
}
