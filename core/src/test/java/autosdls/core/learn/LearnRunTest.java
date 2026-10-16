package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import autosdls.core.Repo;
import autosdls.core.config.RunConfig;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** End-to-end against the scripted reference harness: the specified 3-state SA lifecycle. */
class LearnRunTest {

    @TempDir
    Path tmp;

    @ParameterizedTest
    @ValueSource(strings = {"ttt", "kv", "lstar", "lsharp", "adt"})
    void learnsTheReferenceLifecycleWithEveryLearner(String learner) throws Exception {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.batches = List.of("core");
        c.learner = learner;
        c.eqOracle = "wmethod";
        c.maxStates = 6;
        c.properties = Repo.root().resolve("catalogue/properties");

        LearnRun.Result r = LearnRun.run(Repo.root().resolve("adapters/template"), c, tmp, "template_sdls");
        assertEquals(3, r.model().size(), learner);
        assertTrue(Files.exists(tmp.resolve("template_sdls.dot")));
        assertTrue(Files.exists(tmp.resolve("template_sdls_info.json")));
        assertTrue(Files.exists(tmp.resolve("template_sdls_findings.json")));
        String report = Files.readString(tmp.resolve("template_sdls_report.md"));
        assertTrue(report.contains("## Model learning") && report.contains("## Model checking")
                && report.contains("`SA-HAPPY` | COMP | holds"), report);
        // The reference harness follows the specified lifecycle: every applicable monitor holds.
        assertTrue(r.findings().isEmpty(), r.findings().toString());
        assertEquals(autosdls.core.property.Verdict.HOLDS, r.report().verdict("SA-HAPPY"));

        // Unkeyed --REKEY--> Keyed --START--> Operational --STOP--> Keyed --EXPIRE--> Unkeyed
        assertEquals(List.of("OK", "OK", "OK", "OK"),
                r.model().computeOutput(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)")).asList());
        assertEquals("SA_INVALID_STATE", r.model().computeOutput(List.of("START_SA(SPI_1)")).lastSymbol());

        // The written DOT round-trips and is equivalent to what was learned.
        CompactMealy<String, String> back = ModelIO.readMealy(tmp.resolve("template_sdls.dot"));
        assertNull(ModelIO.separatingWord(r.model(), back, r.alphabet()));
    }

    @Test
    void randomWpThenWpCertifiesTheReferenceLifecycle() throws Exception {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.batches = List.of("core");
        c.eqOracle = "random-wp+wpmethod";
        c.bound = 200;
        c.maxStates = 5;
        c.properties = Repo.root().resolve("catalogue/properties");
        LearnRun.Result r = LearnRun.run(Repo.root().resolve("adapters/template"), c, tmp, "m");
        assertEquals(3, r.model().size());
        String report = Files.readString(tmp.resolve("m_report.md"));
        assertTrue(report.contains("no counterexample up to 5 states") || report.contains("The state bound is 5"), report);
    }

    @Test
    void runsAreDeterministic() throws Exception {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.batches = List.of("core");
        c.eqOracle = "random-wp";
        c.bound = 200;
        Path a = tmp.resolve("a"), b = tmp.resolve("b");
        LearnRun.run(Repo.root().resolve("adapters/template"), c, a, "m");
        LearnRun.run(Repo.root().resolve("adapters/template"), c, b, "m");
        assertEquals(Files.readString(a.resolve("m.dot")), Files.readString(b.resolve("m.dot")));
    }
}
