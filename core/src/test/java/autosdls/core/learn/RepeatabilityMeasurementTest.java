package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterException;
import autosdls.adapter.ReadoutSUL;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RepeatabilityMeasurementTest {
    @TempDir Path tmp;
    private static final ObjectMapper JSON = new ObjectMapper();

    static class Scripted implements ReadoutSUL {
        int resets;
        int steps;
        int posts;
        int position;
        int failReset;
        int failStep;
        int varyingUntil;
        String output = "A";

        @Override public void pre() {
            resets++;
            if (resets == failReset) throw new AdapterException("reset failed");
            position = 0;
        }
        @Override public void post() { posts++; }
        @Override public String step(String input) {
            steps++;
            position++;
            if (steps == failStep) throw new AdapterException("step failed");
            return resets <= varyingUntil && resets % 2 == 0 ? "B" : output;
        }
        @Override public Map<String, String> readout() { return Map.of("position", "" + position); }
    }

    @Test
    void deterministicSutProducesUnitAgreementAndExpectedBound() throws Exception {
        var sut = new Scripted();
        var result = RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m");
        assertTrue(result.consistent());
        assertEquals(1.0, result.stats().get("pair_agreement"));
        assertEquals(1000L, result.stats().get("completed_pairs"));
        assertEquals(2000, sut.resets);
        assertEquals(sut.resets, sut.posts);
        assertEquals((long) sut.steps, result.stats().get("symbol_attempts"));
        var interval = (Map<?, ?>) result.stats().get("confidence_interval");
        assertEquals(0.957053059, (Double) interval.get("lower"), 1e-8);
        assertEquals(1.0, interval.get("upper"));
        assertEquals(1000, Files.readAllLines(tmp.resolve("m_repeatability.jsonl")).size());
        assertEquals("COMPLETE", JSON.readTree(tmp.resolve("m_repeatability.json").toFile()).get("status").asText());
    }

    @Test
    void countsAgreementsAcrossPairs() throws Exception {
        var sut = new Scripted();
        sut.varyingUntil = 1000;
        var result = RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m");
        assertEquals(0.5, result.stats().get("pair_agreement"));
        assertEquals(500L, result.stats().get("conflicting_pairs"));
        assertFalse(result.consistent());
    }

    @Test
    void samplesSameWordsRegardlessOfAlphabetOrderOrSutAnswers() throws Exception {
        var stable = new Scripted();
        var varying = new Scripted();
        varying.varyingUntil = 2000;
        RepeatabilityMeasurement.run(stable, List.of("z", "a", "a"), 13, tmp, "stable");
        var result = RepeatabilityMeasurement.run(varying, List.of("a", "z"), 13, tmp, "varying");
        assertEquals(0.0, result.stats().get("pair_agreement"));
        var first = Files.readAllLines(tmp.resolve("stable_repeatability.jsonl"));
        var second = Files.readAllLines(tmp.resolve("varying_repeatability.jsonl"));
        for (int i = 0; i < first.size(); i++) {
            JsonNode a = JSON.readTree(first.get(i)), b = JSON.readTree(second.get(i));
            assertEquals(a.get("inputs"), b.get("inputs"));
            int length = a.get("inputs").size();
            assertTrue(length >= 1 && length <= 20);
            assertEquals(length, b.get("outputs").get(0).size());
            assertEquals(length, b.get("outputs").get(1).size());
            assertFalse(b.get("agrees").asBoolean());
        }
    }

    @Test
    void comparesWholeOutputWordsEvenWhenLastOutputsAgree() throws Exception {
        var sut = new Scripted() {
            @Override public String step(String input) {
                super.step(input);
                return position == 1 && resets % 2 == 0 ? "B" : "A";
            }
        };
        var result = RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m");
        assertEquals(0.0, result.stats().get("pair_agreement"));
    }

    @Test
    void resetFailureSavesPartialEvidenceWithoutScoringIncompletePair() throws Exception {
        var sut = new Scripted();
        sut.failReset = 4;
        assertThrows(AdapterException.class, () -> RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m"));
        JsonNode summary = JSON.readTree(tmp.resolve("m_repeatability.json").toFile());
        assertEquals("INCOMPLETE", summary.get("status").asText());
        assertEquals(1, summary.get("completed_pairs").asInt());
        assertTrue(summary.get("confidence_interval").isNull());
        var evidence = Files.readAllLines(tmp.resolve("m_repeatability.jsonl"));
        assertEquals(2, evidence.size());
        JsonNode last = JSON.readTree(evidence.getLast());
        assertFalse(last.get("complete").asBoolean());
        assertTrue(last.get("error").asText().contains("reset failed"));
        assertEquals(0, last.get("outputs").get(1).size());
    }

    @Test
    void stepFailureSavesPartialWordAndCleansUp() throws Exception {
        var sut = new Scripted();
        sut.failStep = 2;
        assertThrows(AdapterException.class, () -> RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m"));
        JsonNode summary = JSON.readTree(tmp.resolve("m_repeatability.json").toFile());
        assertTrue(summary.get("pair_agreement").isNull());
        assertTrue(summary.get("confidence_interval").isNull());
        assertEquals(1, sut.posts);
        JsonNode row = JSON.readTree(Files.readAllLines(tmp.resolve("m_repeatability.jsonl")).getFirst());
        assertEquals(List.of("A"), JSON.convertValue(row.get("outputs").get(0), List.class));
    }

    @Test
    void stableSinkOutputsAreFlaggedDespiteAgreement() throws Exception {
        var sut = new Scripted();
        sut.output = "NO_RESPONSE";
        var result = RepeatabilityMeasurement.run(sut, List.of("x"), 7, tmp, "m");
        assertEquals(1.0, result.stats().get("pair_agreement"));
        assertEquals(1000L, result.stats().get("pairs_with_sink_outputs"));
    }

    @Test
    void rejectsEmptyAlphabet() {
        assertThrows(IllegalArgumentException.class, () -> RepeatabilityMeasurement.run(new Scripted(), List.of(), 7, tmp, "m"));
    }
}
