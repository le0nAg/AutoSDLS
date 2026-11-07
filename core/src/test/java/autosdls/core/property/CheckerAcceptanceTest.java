package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import autosdls.core.Repo;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The acceptance test of the Java checker (notes/tracker-dfas.md §5): same verdicts and same
 * witnesses as {@code scripts/check-properties.py} on the learned CryptoLib models. The expected
 * files are that script's verbatim output.
 */
class CheckerAcceptanceTest {

    static Path model(String run) {
        return Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/" + run + "/cryptolib_sdls.dot");
    }

    static CheckReport check(String run) throws Exception {
        CompactMealy<String, String> m = ModelIO.readMealy(model(run));
        List<String> inputs = new java.util.ArrayList<>(m.getInputAlphabet());
        Set<String> outputs = PropertyChecker.outputsOf(m, inputs);
        return PropertyChecker.check(m, inputs, outputs, PropertyCatalogueTest.catalogue(), Map.of());
    }

    static String printed(CheckReport r) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        r.print(new PrintStream(bos, true, StandardCharsets.UTF_8));
        return bos.toString(StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @ValueSource(strings = {"gate-A0", "gate-core"})
    void reproducesTheReferenceCheckerVerbatim(String run) throws Exception {
        String expected = new String(getClass().getResourceAsStream("/check/" + run + ".expected.txt").readAllBytes(),
                StandardCharsets.UTF_8);
        assertEquals(expected, printed(check(run)));
    }

    @Test
    void theFirstFindingIsCreateSaResettingALiveSa() throws Exception {
        CheckReport r = check("gate-A0");
        assertEquals(Set.of("SA-G1.r", "SA-G3.r", "SA-G4.r", "SA-G5.r", "SA-G5.e", "SA-G7"), r.violated());
        assertEquals(8, r.count(Verdict.HOLDS));
        assertEquals(25, r.count(Verdict.NOT_APPLICABLE));
        List<Finding> g5e = r.findings().get("SA-G5.e");
        assertEquals(3, g5e.size());
        Finding unconfounded = g5e.stream().filter(f -> f.tag().equals("required success failed")).findFirst().orElseThrow();
        assertEquals(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "CREATE_SA(SPI_1)", "STOP_SA(SPI_1)"), unconfounded.inputs());
        assertEquals(List.of("OK", "OK", "OK", "SA_INVALID_STATE"), unconfounded.outputs());
        assertEquals("SEC", unconfounded.classification());
        assertEquals(List.of("355.1-B-1 §3.3.3.5.2"), unconfounded.clauseRef());
        assertTrue(g5e.stream().filter(f -> f.tag().contains("SA-G6.r holds")).count() == 2);
        g5e.forEach(f -> assertTrue(!f.confirmedOnSut()));
    }

    @Test
    void theAdapterDeclaredInitialStateMatters() throws Exception {
        CompactMealy<String, String> m = ModelIO.readMealy(model("gate-A0"));
        List<String> inputs = new java.util.ArrayList<>(m.getInputAlphabet());
        Set<String> outputs = PropertyChecker.outputsOf(m, inputs);
        // A tracker that believes the SA starts Keyed sees START_SA fail where the reference requires success.
        CheckReport r = PropertyChecker.check(m, inputs, outputs, PropertyCatalogueTest.catalogue(), Map.of("sa_lifecycle", "Keyed"));
        assertEquals(Verdict.VIOLATED, r.verdict("SA-HAPPY"));
        assertEquals(Verdict.HOLDS, check("gate-A0").verdict("SA-HAPPY"));
    }

    @Test
    void agreesWithTheLivePythonReference() throws Exception {
        assumeTrue(pythonWithYaml(), "python3 + pyyaml not available");
        for (String run : List.of("gate-A0", "gate-core")) {
            Process p = new ProcessBuilder("python3", "scripts/check-properties.py",
                    model(run).toString(), "catalogue/properties")
                    .directory(Repo.root().toFile()).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(p.waitFor(60, TimeUnit.SECONDS));
            assertEquals(0, p.exitValue(), out);
            assertEquals(out, printed(check(run)), run);
        }
    }

    private static boolean pythonWithYaml() {
        try {
            Process p = new ProcessBuilder("python3", "-c", "import yaml").redirectErrorStream(true).start();
            return p.waitFor(10, TimeUnit.SECONDS) && p.exitValue() == 0
                    && Files.exists(Repo.root().resolve("scripts/check-properties.py"));
        } catch (Exception e) {
            return false;
        }
    }
}
