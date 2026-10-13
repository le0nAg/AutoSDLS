package autosdls.core.ltsmin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.PrintStream;
import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import autosdls.core.property.CheckReport;
import autosdls.core.property.PropertyCatalogue;
import autosdls.core.property.PropertyChecker;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.Verdict;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

/**
 * The cross-check on the A0 gate model with its recorded readout labels: LTSmin and the tracker
 * DFAs must agree on every comparable monitor. Skipped when the LTSmin binaries are not found.
 */
class LtsminCheckTest {

    @Test
    void ltsminAgreesWithTheTrackerOnA0() throws Exception {
        LtsminCheck.configurePath(null);
        assumeTrue(LtsminCheck.installed(), "LTSmin binaries not found");

        CompactMealy<String, String> m = ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        StateLabels labels = StateLabels.read(Repo.root().resolve("core/src/test/resources/ltsmin/gate-A0_labels.json"));
        List<PropertySpec> catalogue = PropertyCatalogue.load(Repo.root().resolve("catalogue/properties"));
        Map<String, List<LtsminClause>> clauses = LtsminClause.load(Repo.root().resolve("catalogue/properties"));
        CheckReport tracker = PropertyChecker.check(m, inputs, PropertyChecker.outputsOf(m, inputs), catalogue,
                Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active"));

        List<LtsminCheck.Result> results = LtsminCheck.run(m, inputs, labels, catalogue, clauses, tracker,
                new PrintStream(PrintStream.nullOutputStream()));
        assertTrue(results.stream().allMatch(x -> x.agreement() == LtsminCheck.Agreement.AGREE),
                results.stream().filter(x -> x.agreement() != LtsminCheck.Agreement.AGREE).map(Object::toString).toList().toString());
        Map<String, Verdict> v = new java.util.HashMap<>();
        results.forEach(x -> v.put(x.monitor(), x.ltsmin()));
        assertEquals(Verdict.VIOLATED, v.get("SA-G1.r"));
        assertEquals(Verdict.VIOLATED, v.get("SA-G5.e"));
        assertEquals(Verdict.HOLDS, v.get("SA-G2.r"));
        assertEquals(Verdict.HOLDS, v.get("SA-HAPPY"));
        assertEquals(Verdict.NOT_APPLICABLE, v.get("XM-1"));
        // the witness names the SUT's own readout after each step
        LtsminCheck.Result g5e = results.stream().filter(x -> x.monitor().equals("SA-G5.e")).findFirst().orElseThrow();
        assertTrue(g5e.witness().contains("CREATE_SA(SPI_1)/OK [sa=Unkeyed"), g5e.witness());
    }
}
