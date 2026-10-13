package autosdls.core.ltsmin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

/** Rendering only: no LTSmin binary needed. */
class LtsminRendererTest {

    static LtsminRenderer a0() throws Exception {
        CompactMealy<String, String> m = ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
        StateLabels labels = StateLabels.read(Repo.root().resolve("core/src/test/resources/ltsmin/gate-A0_labels.json"));
        return new LtsminRenderer(m, m.getInputAlphabet(), labels);
    }

    @Test
    void atomsAndInitialLabels() throws Exception {
        LtsminRenderer r = a0();
        assertEquals(Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active"), r.initialLabels());
        assertEquals(List.of("sa_lifecycle", "key_lifecycle"), r.machines());
        assertEquals("sa_lifecycle == \"Keyed\"", LtsminRenderer.atom("sa_lifecycle", "Keyed"));
        assertEquals("!(output == \"OK\")", LtsminRenderer.atom("output", "!OK"));
    }

    @Test
    void clauseRendering() throws Exception {
        LtsminRenderer r = a0();
        // stateless: [] (input -> THEN)
        String lost = "(output == \"NO_RESPONSE\" || output == \"REFUSED\")";
        assertEquals("[] (input == \"STOP_SA(SPI_1)\" -> (" + lost + " || !(output == \"OK\")))",
                r.render(new LtsminClause(Map.of(), "STOP_SA(SPI_1)", Map.of("output", "!OK"))));
        // state-conditioned, initial readout matches `when`: the [] clause plus its position-0 instance
        assertEquals("([] (sa_lifecycle == \"Unkeyed\" -> X (input == \"START_SA(SPI_1)\" -> (" + lost + " || !(output == \"OK\"))))) "
                + "&& (input == \"START_SA(SPI_1)\" -> (" + lost + " || !(output == \"OK\")))",
                r.render(new LtsminClause(Map.of("sa_lifecycle", "Unkeyed"), "START_SA(SPI_1)", Map.of("output", "!OK"))));
        // state-conditioned on a non-initial state, two-atom THEN: no position-0 instance
        String h = r.render(new LtsminClause(Map.of("sa_lifecycle", "Keyed"), "START_SA(SPI_1)",
                new java.util.LinkedHashMap<>(Map.of("output", "OK")) {{ put("sa_lifecycle", "Operational"); }}));
        assertTrue(h.startsWith("[] (sa_lifecycle == \"Keyed\" -> X (input == \"START_SA(SPI_1)\" -> (" + lost + " || ("), h);
        assertTrue(h.contains("output == \"OK\"") && h.contains("sa_lifecycle == \"Operational\""), h);
        assertFalse(h.contains("&& (input"), "Keyed is not the initial readout: " + h);
        // input outside the alphabet: not rendered; machine without readout: reported
        assertNull(r.render(new LtsminClause(Map.of(), "PING", Map.of("output", "OK"))));
        assertEquals(java.util.Set.of("mc_alarm"), r.missingMachines(new LtsminClause(Map.of("mc_alarm", "clear"), "PING", Map.of())));
        // a monitor is the conjunction of its renderable clauses
        String mon = r.renderMonitor(List.of(new LtsminClause(Map.of(), "STOP_SA(SPI_1)", Map.of("output", "!OK")),
                                             new LtsminClause(Map.of(), "PING", Map.of("output", "OK")),
                                             new LtsminClause(Map.of("mc_alarm", "clear"), "STOP_SA(SPI_1)", Map.of())));
        assertEquals("([] (input == \"STOP_SA(SPI_1)\" -> (" + lost + " || !(output == \"OK\"))))", mon);
        assertNull(r.renderMonitor(List.of(new LtsminClause(Map.of(), "PING", Map.of("output", "OK")))));
    }

    @Test
    void catalogueClausesLoad() throws Exception {
        Map<String, List<LtsminClause>> all = LtsminClause.load(Repo.root().resolve("catalogue/properties"));
        assertEquals(34, all.size());
        assertEquals(3, all.get("SA-G1.r").size());
        assertEquals("!OK", all.get("SA-G1.r").get(0).then().get("output"));
        assertEquals(Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active"), all.get("SA-HAPPY").get(1).when());
        assertTrue(all.get("XM-1").stream().allMatch(c -> c.when().isEmpty()));
    }
}
