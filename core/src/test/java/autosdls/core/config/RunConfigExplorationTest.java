package autosdls.core.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RunConfigExplorationTest {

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
    void disabledByDefaultAndDescribedInFull() throws IOException {
        RunConfig c = load("seed: 1\n");
        assertFalse(c.exploration.enabled);
        Map<?, ?> x = (Map<?, ?>) c.describe().get("exploration");
        assertEquals(false, x.get("enabled"));
        assertEquals(List.of(1, 2, 4, 8, 16), x.get("repetition_checkpoints"));
        assertEquals(RunConfig.Exploration.DEFAULT_STRATEGIES, x.get("strategies"));
    }

    @Test
    void parsesEveryKey() throws IOException {
        RunConfig c = load("""
                exploration:
                  enabled: true
                  budget: {per_hypothesis_symbols: 10, total_symbols: 20, max_query_length: 7}
                  strategies: [cycles]
                  access: {max_histories_per_state: 2}
                  bounded_sequences: {max_depth: 0}
                  cycles: {max_length: 2, max_per_state: 3, repetition_checkpoints: [1, 3]}
                  continuations: {characterizing_set: false, max_generic_depth: 1, max_per_state: 5}
                  confirmation: {fresh_replays: 3}
                """);
        RunConfig.Exploration x = c.exploration;
        assertTrue(x.enabled);
        assertEquals(10, x.perHypothesisSymbols);
        assertEquals(20, x.totalSymbols);
        assertEquals(7, x.maxQueryLength);
        assertEquals(List.of("cycles"), x.strategies);
        assertEquals(2, x.maxHistoriesPerState);
        assertEquals(0, x.boundedMaxDepth);
        assertEquals(2, x.cycleMaxLength);
        assertEquals(3, x.cycleMaxPerState);
        assertEquals(List.of(1, 3), x.repetitionCheckpoints);
        assertFalse(x.characterizingSet);
        assertEquals(1, x.maxGenericDepth);
        assertEquals(5, x.continuationsPerState);
        assertEquals(3, x.freshReplays);
    }

    @Test
    void parsesTheEffectivenessKeys() throws IOException {
        RunConfig c = load("""
                exploration:
                  budget: {lookahead: 0, max_generation_steps: 99}
                  strategies: [trace_frontier, transition_pairs]
                  cycles: {balanced: false, checkpoint_neighbors: false, sampled_checkpoints: 0}
                  continuations: {balanced: false}
                  trace_frontier: {max_nodes: 50, max_extension: 2, max_probes: 9}
                  transition_pairs: {continuations: 1, unguided_share: 0.5}
                """);
        RunConfig.Exploration x = c.exploration;
        assertEquals(0, x.lookahead);
        assertEquals(99, x.maxGenerationSteps);
        assertEquals(List.of("trace_frontier", "transition_pairs"), x.strategies);
        assertFalse(x.cyclesBalanced);
        assertFalse(x.checkpointNeighbors);
        assertEquals(0, x.sampledCheckpoints);
        assertFalse(x.continuationsBalanced);
        assertEquals(50, x.frontierMaxNodes);
        assertEquals(2, x.frontierMaxExtension);
        assertEquals(9, x.frontierMaxProbes);
        assertEquals(1, x.pairContinuations);
        assertEquals(0.5, x.pairUnguidedShare);
        Map<?, ?> d = (Map<?, ?>) c.describe().get("exploration");
        assertEquals(0, d.get("lookahead"));
        assertEquals(false, d.get("continuations_balanced"));
    }

    @Test
    void malformedEffectivenessKeysAreRejected() {
        rejects("exploration:\n  budget: {lookahead: -1}\n", "lookahead must be >= 0");
        rejects("exploration:\n  budget: {max_generation_steps: 0}\n", "max_generation_steps must be >= 1");
        rejects("exploration:\n  cycles: {sampled_checkpoints: -2}\n", "sampled_checkpoints must be >= 0");
        rejects("exploration:\n  transition_pairs: {unguided_share: 2}\n", "unguided_share must be in [0, 1]");
        rejects("exploration:\n  trace_frontier: {max_depth: 3}\n", "unknown key 'max_depth'");
        rejects("exploration:\n  continuations: {balanced: maybe}\n", "true or false");
    }

    @Test
    void legacyRepetitionsAndExplorationAreExclusive() {
        rejects("equivalence:\n  repetitions: 8\nexploration:\n  enabled: true\n", "exclusive");
    }

    @Test
    void legacyRepetitionsAloneStillLoad() throws IOException {
        assertEquals(8, load("equivalence:\n  repetitions: 8\n").repetitions);
    }

    @Test
    void cliStyleOverridesAreValidatedToo() throws IOException {
        RunConfig c = load("equivalence:\n  repetitions: 8\n");
        c.exploration.enabled = true;
        assertThrows(IllegalArgumentException.class, c::validate);
    }

    @Test
    void malformedSettingsAreRejectedBeforeAnyRun() {
        rejects("exploration:\n  enabeld: true\n", "unknown key 'enabeld'");
        rejects("exploration:\n  cycles: {max_lenght: 2}\n", "unknown key 'max_lenght'");
        rejects("exploration:\n  budget: {total_symbols: 0}\n", "total_symbols must be >= 1");
        rejects("exploration:\n  strategies: [random_dance]\n", "unknown exploration strategy");
        rejects("exploration:\n  strategies: []\n", "strategies is empty");
        rejects("exploration:\n  strategies: [cycles, cycles]\n", "twice");
        rejects("exploration:\n  cycles: {repetition_checkpoints: [4, 2]}\n", "strictly increasing");
        rejects("exploration:\n  enabled: yes please\n", "true or false");
        rejects("exploration:\n  budget: {max_query_length: lots}\n", "must be a number");
        rejects("exploration: true\n", "must be a mapping");
    }

    @Test
    void referenceModelsAreParsedAndTiedToTheirStrategy() throws IOException {
        RunConfig c = load("exploration:\n  strategies: [reference_models, cycles]\n"
                + "  reference_models:\n    - {id: v131, model: old/m.dot, context: old/m_info.json}\n");
        assertEquals("v131", c.exploration.referenceModels.getFirst().id());
        assertEquals("old/m_info.json", c.exploration.referenceModels.getFirst().context());
        rejects("exploration:\n  strategies: [reference_models]\n", "reference_models must be listed");
        rejects("exploration:\n  reference_models: [{id: a, model: m.dot}]\n", "reference_models must be listed");
        rejects("exploration:\n  strategies: [reference_models]\n  reference_models: [{id: a}]\n", "need id and model");
        rejects("exploration:\n  strategies: [reference_models]\n  reference_models: [{id: a, model: m.dot, modle: x}]\n",
                "unknown key 'modle'");
        rejects("exploration:\n  strategies: [reference_models]\n"
                + "  reference_models: [{id: a, model: m.dot}, {id: a, model: n.dot}]\n", "distinct");
    }

    @Test
    void shippedRunYamlLoads() throws IOException {
        RunConfig c = RunConfig.load(Path.of("../config/run.yaml"));
        assertFalse(c.exploration.enabled);
    }
}
