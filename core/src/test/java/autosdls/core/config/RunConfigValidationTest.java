package autosdls.core.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.core.Repo;

class RunConfigValidationTest {

    @TempDir
    Path tmp;

    private RunConfig load(String yaml) throws IOException {
        Path f = tmp.resolve("run.yaml");
        Files.writeString(f, yaml);
        return RunConfig.load(f);
    }

    private void rejects(String yaml, String message) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> load(yaml));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    @Test
    void defaultsAreTheShippedConfig() throws IOException {
        RunConfig shipped = RunConfig.load(Repo.root().resolve("config/run.yaml"));
        assertEquals(new RunConfig.Validation().describe(), shipped.validation.describe());
        assertFalse(shipped.exploration.enabled, "validation settings never enable learning-time exploration");
    }

    @Test
    void sectionsOverlayTheDefaults() throws IOException {
        RunConfig c = load("""
                validation:
                  budget: {total_symbols: 1000, preflight_symbols: 100}
                  families: [random, structured]
                  required: [structured]
                  random: {words: 10, max_length: 5, share: 2}
                  structured:
                    strategies: [cycles]
                    cycles: {max_per_state: 7}
                  preflight:
                    histories: ["a;b", "c"]
                """);
        RunConfig.Validation v = c.validation;
        assertEquals(1000, v.totalSymbols);
        assertEquals(List.of("structured"), v.requiredFamilies());
        assertEquals(10, v.randomWords);
        assertEquals(2.0, v.shares.get("random"));
        assertEquals(List.of("cycles"), v.structured.strategies);
        assertEquals(7, v.structured.cycleMaxPerState);
        assertEquals(2, v.structured.cycleMaxLength, "unset structured keys keep the validation defaults");
        assertEquals(List.of(List.of("a", "b"), List.of("c")), v.preflightHistories);
    }

    @Test
    void malformedSettingsAreRejected() {
        rejects("validation: {colour: red}\n", "unknown key 'colour'");
        rejects("validation: {budget: {total_symbol: 5}}\n", "unknown key 'total_symbol'");
        rejects("validation: {families: [random, fuzz]}\n", "unknown validation family 'fuzz'");
        rejects("validation: {families: [random], required: [generic]}\n", "not in families");
        rejects("validation: {budget: {total_symbols: 10, preflight_symbols: 20}}\n", "preflight_symbols");
        rejects("validation: {raw_variation: maybe}\n", "raw_variation");
        rejects("validation: {random: {min_length: 5, max_length: 2}}\n", "max_length");
        rejects("validation: {structured: {budget: {total_symbols: 1}}}\n", "unknown key 'budget'");
        rejects("validation: {structured: {cycles: {max_length: 0}}}\n", "cycles.max_length");
        rejects("validation: [1, 2]\n", "validation must be a mapping");
    }
}
