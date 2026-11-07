package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.property.Verdict;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RepeatabilityLearnTest {
    @TempDir Path tmp;

    private LearnRun.Result run(RepeatabilityMeasurementTest.Scripted sut, String learner, String oracle, boolean measure) throws Exception {
        RunConfig c = RunConfig.defaults();
        c.learner = learner;
        c.eqOracle = oracle;
        c.maxStates = 1;
        c.bound = 10;
        c.repeatMeasurement = measure;
        c.properties = tmp.resolve("properties");
        Files.createDirectories(c.properties);
        Files.writeString(c.properties.resolve("A-ONLY.yaml"), """
                id: A-ONLY
                title: x returns A
                class: SEC
                machine: example
                nl: x returns A
                ltl: G(x -> A)
                dfa:
                  alphabet: {inputs: [x], requires: [x]}
                  states: [GOOD, BAD]
                  initial: GOOD
                  bad: BAD
                  transitions:
                    - {from: GOOD, in: x, out: B, to: BAD}
                """);
        var alphabet = new LearnAlphabet(List.of("x"), List.of("A", "B"), List.of(), Map.of(), Map.of());
        return LearnRun.learn(sut, null, alphabet, Map.of(), c, tmp, "m", Map.of());
    }

    @ParameterizedTest
    @ValueSource(strings = {"ttt", "kv", "lstar", "lsharp", "adt"})
    void measuresBeforeLearningWithAllLearners(String learner) throws Exception {
        var sut = new RepeatabilityMeasurementTest.Scripted();
        var result = run(sut, learner, "wmethod", true);
        Map<?, ?> measured = (Map<?, ?>) result.stats().get("repeatability");
        assertEquals(1.0, measured.get("pair_agreement"));
        assertEquals(1000L, measured.get("completed_pairs"));
        assertEquals(((Number) result.stats().get("symbols_total")).longValue()
                + ((Number) measured.get("symbol_attempts")).longValue(), sut.steps);
        assertEquals(((Number) result.stats().get("resets_total")).longValue()
                + ((Number) measured.get("reset_attempts")).longValue(), sut.resets);
        assertEquals(true, result.stats().get("evidence_consistent"));
        assertEquals(Verdict.HOLDS, result.report().verdict("A-ONLY"));
        assertTrue(Files.readString(tmp.resolve("m_report.md")).contains("### Observed repeatability"));
    }

    @Test
    void qualifiesLearningVerdictsWhenMeasurementConflicts() throws Exception {
        var sut = new RepeatabilityMeasurementTest.Scripted();
        sut.varyingUntil = 2000;
        var result = run(sut, "ttt", "random-walk", true);
        Map<?, ?> measured = (Map<?, ?>) result.stats().get("repeatability");
        assertTrue(((Number) measured.get("conflicting_pairs")).longValue() > 0);
        assertEquals(false, result.stats().get("evidence_consistent"));
        assertEquals(Verdict.INCONCLUSIVE, result.report().verdict("A-ONLY"));
        assertTrue(Files.readString(tmp.resolve("m_report.md")).contains("Fresh executions disagreed"));
    }

    @Test
    void disabledAddsNoExecutionsOrEvidence() throws Exception {
        var sut = new RepeatabilityMeasurementTest.Scripted();
        var result = run(sut, "ttt", "wmethod", false);
        assertEquals(((Number) result.stats().get("symbols_total")).longValue(), sut.steps);
        assertFalse(result.stats().containsKey("repeatability"));
        assertFalse(Files.exists(tmp.resolve("m_repeatability.jsonl")));
    }
}
