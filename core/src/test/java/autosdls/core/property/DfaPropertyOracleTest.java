package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.core.Repo;
import autosdls.core.alphabet.AlphabetLoader;
import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import autosdls.core.report.ModelIO;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Black-box checking against a simulator of the learned CryptoLib A0 model: the property oracles
 * must disprove exactly what the static checker reports, confirmed on the (simulated) SUT, without
 * changing what is learned.
 */
class DfaPropertyOracleTest {

    static final Map<String, String> INIT = Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active");
    static final Set<String> EXPECTED = Set.of("SA-G1.r", "SA-G3.r", "SA-G4.r", "SA-G5.r", "SA-G5.e", "SA-G7");

    @TempDir
    Path tmp;

    static CompactMealy<String, String> gateA0() throws Exception {
        return ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
    }

    static LearnAlphabet a0() throws Exception {
        return AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.yaml")).select(List.of("A0"));
    }

    static RunConfig cfg(RunConfig.Schedule schedule) {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.properties = Repo.root().resolve("catalogue/properties");
        c.batches = List.of("A0");
        c.eqOracle = "wmethod";
        c.maxStates = 6;
        c.schedule = schedule;
        return c;
    }

    LearnRun.Result learn(CompactMealy<String, String> sut, RunConfig c, String name) throws Exception {
        return LearnRun.learn(new MealySimulatorSUL<>(sut), null, a0(), INIT, c, tmp.resolve(name), name, Map.of());
    }

    @Test
    @SuppressWarnings("unchecked")
    void perHypothesisDisprovesTheCatalogueOnTheSut() throws Exception {
        CompactMealy<String, String> sut = gateA0();
        LearnRun.Result r = learn(sut, cfg(RunConfig.Schedule.per_hypothesis), "bbc");

        assertEquals(EXPECTED, r.report().violated());
        assertFalse(r.findings().isEmpty());
        r.findings().forEach(f -> assertTrue(f.confirmedOnSut(), f.toString()));
        r.findings().forEach(f -> assertTrue(f.supportsViolation(), f.toString()));
        // confirm (default on) is the second, independent execution: every violated monitor has a reproduced witness,
        // and the per-hypothesis observation of the same witness was folded into it, not listed twice
        for (String m : r.report().violated()) {
            List<Finding> fs = r.report().findings().get(m);
            assertTrue(fs.stream().anyMatch(f -> f.evidence() == Finding.Evidence.REPRODUCED
                    && f.reproduction() == Finding.Reproduction.MATCHED), m + ": " + fs);
            assertEquals(fs.size(), fs.stream().map(f -> List.of(f.edge(), f.inputs(), f.outputs())).distinct().count(), m + ": " + fs);
        }
        assertNull(ModelIO.separatingWord(r.model(), sut, r.alphabet()), "BBC must not change what is learned");
        assertTrue(Files.exists(tmp.resolve("bbc/bbc_findings.json")));

        Map<String, Object> bbc = (Map<String, Object>) r.stats().get("bbc");
        Map<String, Object> disproved = (Map<String, Object>) bbc.get("disproved");
        assertEquals(EXPECTED, disproved.keySet());
        for (Object e : disproved.values()) {
            int states = (Integer) ((Map<String, Object>) e).get("hypothesis_states");
            assertTrue(states >= 1 && states <= 4, "found on a hypothesis with " + states + " states");
        }
        // Every .r is a one-step no-op: found on the very first hypothesis.
        assertEquals(1, ((Map<String, Object>) disproved.get("SA-G5.r")).get("hypothesis_states"));
        assertTrue(((Number) bbc.get("replay_queries")).longValue() > 0);
        assertEquals(25, ((List<?>) bbc.get("not_applicable")).size());
        System.out.println("[bbc] " + bbc);
    }

    @Test
    void endOnlyConfirmsTheStaticFindingsByReplay() throws Exception {
        LearnRun.Result r = learn(gateA0(), cfg(RunConfig.Schedule.end_only), "end");
        assertEquals(EXPECTED, r.report().violated());
        r.findings().forEach(f -> assertTrue(f.confirmedOnSut(), f.toString()));
        assertNull(r.stats().get("bbc"));
        assertEquals(3, r.report().findings().get("SA-G5.e").size());
    }

    @Test
    void finalReplayDriftSurvivesMergingEarlierObservationsAndReachesTheReport() throws Exception {
        RunConfig config = cfg(RunConfig.Schedule.per_hypothesis);
        LearnRun.Result baseline = learn(gateA0(), config, "stable");
        long learningResets = ((Number) baseline.stats().get("resets")).longValue();
        MealySimulatorSUL<String, String> simulator = new MealySimulatorSUL<>(gateA0());
        SUL<String, String> drifting = new SUL<>() {
            long resets;
            @Override public void pre() { resets++; simulator.pre(); }
            @Override public void post() { simulator.post(); }
            @Override public String step(String input) {
                String output = simulator.step(input);
                return resets > learningResets ? "ERROR" : output;
            }
        };

        LearnRun.Result result = LearnRun.learn(drifting, null, a0(), INIT, config, tmp.resolve("drift"), "drift", Map.of());

        assertEquals(false, result.stats().get("evidence_consistent"));
        assertEquals(Verdict.INCONCLUSIVE, result.report().verdict("SA-G1.r"));
        assertEquals(0, result.report().count(Verdict.HOLDS));
        List<Finding> witnesses = result.report().findings().get("SA-G1.r");
        assertTrue(witnesses.stream().anyMatch(f -> f.evidence() == Finding.Evidence.OBSERVED));
        assertTrue(witnesses.stream().anyMatch(f -> f.reproduction() == Finding.Reproduction.DIFFERED
                && f.inputs().equals(List.of("START_SA(SPI_1)")) && f.replayOutputs().equals(List.of("ERROR"))));

        ObjectMapper json = new ObjectMapper();
        assertFalse(json.readTree(tmp.resolve("drift/drift_info.json").toFile()).get("evidence_consistent").asBoolean());
        Finding[] saved = json.readValue(tmp.resolve("drift/drift_findings.json").toFile(), Finding[].class);
        assertTrue(List.of(saved).stream().anyMatch(f -> f.reproduction() == Finding.Reproduction.DIFFERED));
        String report = Files.readString(tmp.resolve("drift/drift_report.md"));
        assertTrue(report.contains("Fresh executions disagreed; repeatability is not established."), report);
        assertTrue(report.contains("Fresh replay outputs: `[ERROR]`"), report);
        assertFalse(report.contains("holds (no counterexample up to"), report);
    }

    @Test
    @SuppressWarnings("unchecked")
    void spuriousWitnessesRefineTheHypothesis() throws Exception {
        // Mutant: REKEY_SA on a Keyed SA is rejected. The first hypothesis (one state, REKEY/OK)
        // still has the SA-G3.r witness REKEY·REKEY, the SUT disagrees - a hypothesis counterexample.
        CompactMealy<String, String> sut = ModelIO.relabelInputs(gateA0(), gateA0().getInputAlphabet(), s -> s);
        String rekey = "REKEY_SA(SPI_1, KEY_A)";
        Integer keyed = sut.getSuccessor(sut.getInitialState(), rekey);
        Integer succ = sut.getSuccessor(keyed, rekey);
        sut.setTransition(keyed, rekey, succ, "SA_INVALID_STATE");

        LearnRun.Result r = learn(sut, cfg(RunConfig.Schedule.per_hypothesis), "mutant");
        Map<String, Object> bbc = (Map<String, Object>) r.stats().get("bbc");
        assertTrue(((Number) bbc.get("hypothesis_counterexamples")).intValue() >= 1, bbc.toString());
        assertNull(ModelIO.separatingWord(r.model(), sut, r.alphabet()));
        assertEquals(Verdict.VIOLATED, r.report().verdict("SA-G3.r")); // still violated from Null and Operational
        assertTrue(r.report().findings().get("SA-G3.r").stream().noneMatch(f -> f.edge().startsWith("Keyed ")));
    }

    @Test
    @SuppressWarnings("unchecked")
    void randomTestingHoldsIsQualifiedWithoutACompletenessBound() throws Exception {
        RunConfig c = cfg(RunConfig.Schedule.end_only);
        c.eqOracle = "random-wp";
        c.bound = 20;
        LearnRun.Result r = learn(gateA0(), c, "random");
        Map<String, Object> outcome = (Map<String, Object>) r.stats().get("run_outcome");
        assertEquals("CONFORMANCE_COMPLETED", outcome.get("termination"));
        assertEquals(true, outcome.get("final_conformance_completed"));
        String markdown = Files.readString(tmp.resolve("random/random_report.md"));
        assertTrue(markdown.contains("random testing has no completeness guarantee"), markdown);
        assertTrue(markdown.contains("holds on model (random testing, no completeness bound)"), markdown);
        assertFalse(markdown.contains("correct for every implementation"), markdown);
        assertFalse(markdown.contains("no counterexample up to"), markdown);
    }

    @Test
    @SuppressWarnings("unchecked")
    void stopOnFirstEndsLearningEarly() throws Exception {
        LearnRun.Result full = learn(gateA0(), cfg(RunConfig.Schedule.end_only), "full");
        RunConfig c = cfg(RunConfig.Schedule.per_hypothesis);
        c.stopOnFirst = true;
        LearnRun.Result early = learn(gateA0(), c, "early");

        Map<String, Object> bbc = (Map<String, Object>) early.stats().get("bbc");
        assertFalse(((Map<String, Object>) bbc.get("disproved")).isEmpty());
        Map<String, Object> outcome = (Map<String, Object>) early.stats().get("run_outcome");
        assertTrue(outcome != null, "termination must be recorded, not inferred from the oracle configuration");
        assertEquals("STOP_ON_FIRST", outcome.get("termination"));
        assertEquals(false, outcome.get("final_conformance_completed"));
        assertEquals(0, early.report().count(Verdict.HOLDS));
        String markdown = Files.readString(tmp.resolve("early/early_report.md"));
        assertTrue(markdown.contains("INCONCLUSIVE"), markdown);
        assertFalse(markdown.contains("correct for every implementation"), markdown);
        long fullSymbols = ((Number) full.stats().get("symbols_total")).longValue();
        long earlySymbols = ((Number) early.stats().get("symbols_total")).longValue();
        assertTrue(earlySymbols < fullSymbols, earlySymbols + " vs " + fullSymbols);
        System.out.printf("[bbc] stop_on_first: %d symbols vs %d for a full run (%.1f%%)%n",
                earlySymbols, fullSymbols, 100.0 * earlySymbols / fullSymbols);
    }
}
