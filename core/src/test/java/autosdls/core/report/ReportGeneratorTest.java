package autosdls.core.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import autosdls.core.alphabet.AlphabetLoader;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import autosdls.core.property.PropertyCatalogue;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportGeneratorTest {

    @TempDir
    Path tmp;

    @Test
    void legacyArtifactsDoNotAcquireReproductionOrCompletenessClaims() throws Exception {
        Files.writeString(tmp.resolve("old_info.json"), """
                {"config":{"eq_oracle":"wmethod","max_states":6},
                 "property_verdicts":{"VIOLATED":["X"],"HOLDS":["Y"]}}
                """);
        Files.writeString(tmp.resolve("old_findings.json"), """
                [{"monitor":"X","property":"X","classification":"SEC","clauseRef":[],
                  "edge":"bad","inputs":["a"],"outputs":["OK"],"confirmedOnSut":true,"tag":""}]
                """);
        String report = Files.readString(ReportGenerator.write(tmp, "old", List.of()));
        assertTrue(report.contains("UNKNOWN"), report);
        assertFalse(report.contains("correct for every implementation"), report);
        assertFalse(report.contains("**confirmed on the SUT**"), report);
    }

    @Test
    void reportsALearnedRunWithFindings() throws Exception {
        var sut = ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.properties = Repo.root().resolve("catalogue/properties");
        c.batches = List.of("A0");
        c.schedule = RunConfig.Schedule.per_hypothesis;
        var usable = AlphabetLoader.load(c.alphabet).select(List.of("A0"));
        LearnRun.learn(new MealySimulatorSUL<>(sut), null, usable, Map.of("sa_lifecycle", "Unkeyed"), c, tmp, "sim", Map.of("adapter", "simulated-cryptolib"));

        Path report = tmp.resolve("sim_report.md");
        assertTrue(Files.exists(report));
        String md = Files.readString(report);
        assertTrue(md.startsWith("# AutoSDLS run report \u2014 simulated-cryptolib"));
        assertTrue(md.contains("- **SUT:** simulated-cryptolib"));
        for (String section : List.of("## Model learning", "### Unexpected behaviours", "## Conformance testing",
                "## Model checking", "### Rule 1 \u2014 `SA-G1.r`", "### Rule 6 \u2014 `SA-G5.e`", "## Differential")) {
            assertTrue(md.contains(section), section);
        }
        assertTrue(md.contains("**6 violated**, 8 hold, 25 not applicable; 0 inconclusive."), md);
        assertTrue(md.contains("- **LTL:** `G(¬@Null → ¬(CREATE_SA(SPI_1) ∧ OK))`"), "LTL of SA-G5.r");
        assertTrue(md.contains("evidence **REPRODUCED**, reproduction **MATCHED**, impact **NOT_ASSESSED**"), md);
        assertFalse(md.contains("confirmed on the SUT"), md);
        assertFalse(md.contains("correct for every implementation"), md);
        assertTrue(md.contains("Termination: **CONFORMANCE_COMPLETED**"), md);
        assertTrue(md.contains("disproved on the 4-state hypothesis"), "SA-G5.e BBC line");
        assertTrue(md.contains("DELETE_SA(SPI_1)/ERROR"), "unexpected behaviour: DELETE_SA answers ERROR outside Unkeyed");
        assertTrue(md.contains("![learned model](sim.svg)") || md.contains("`dot` not available"));

        // Regeneration from the directory alone gives the same report (modulo the timestamp line).
        assertEquals("sim", ReportGenerator.modelName(tmp));
        Path again = ReportGenerator.write(tmp, "sim", PropertyCatalogue.load(c.properties));
        assertEquals(strip(md), strip(Files.readString(again)));

        // A <name>_stress.json next to the run folds a repetition-stress section into the report.
        Files.writeString(tmp.resolve("sim_stress.json"), """
                {"k": 64, "inputs": null, "states": "all", "self_loops": 24, "tested": 24, "skipped_sink": 0,
                 "states_skipped_drift": 0, "steps": 1560, "resets": 24,
                 "divergences": [{"state": 0, "readout": {"sa_lifecycle": "Unkeyed"}, "access": [], "input": "CREATE_SA(SPI_1)",
                                  "expected": "OK", "got": "ERROR", "repetitions": 43},
                                 {"state": 0, "readout": {"sa_lifecycle": "Unkeyed"}, "access": [], "input": "CREATE_SA(SPI_1)",
                                  "expected": "OK", "got": "ERROR", "repetitions": 64, "kind": "continuation",
                                  "continuation_step": "REKEY_SA(SPI_1, KEY_A)",
                                  "reproduction": "RESET · CREATE_SA(SPI_1) × 64 · REKEY_SA(SPI_1, KEY_A)"}]}
                """);
        String withStress = Files.readString(ReportGenerator.write(tmp, "sim", PropertyCatalogue.load(c.properties)));
        assertTrue(withStress.contains("## Repetition stress"));
        assertTrue(withStress.contains("**2 divergence(s)**"));
        // legacy row (no kind key) renders as a repeat divergence
        assertTrue(withStress.contains("| s0 | {sa_lifecycle=Unkeyed} | repeat | `CREATE_SA(SPI_1)` | OK | ERROR | 43 | `RESET · CREATE_SA(SPI_1) × 43` |"), withStress);
        // continuation-kind row shows the repeated op, the failed continuation step, and the full reproduction
        assertTrue(withStress.contains("| s0 | {sa_lifecycle=Unkeyed} | continuation | `CREATE_SA(SPI_1) →then REKEY_SA(SPI_1, KEY_A)` | OK | ERROR | 64 | `RESET · CREATE_SA(SPI_1) × 64 · REKEY_SA(SPI_1, KEY_A)` |"), withStress);
        assertTrue(withStress.indexOf("## Repetition stress") < withStress.indexOf("## Differential"));
    }

    private static String strip(String md) {
        return md.replaceAll("- \\*\\*Date:\\*\\* .*\\n", "");
    }
}
