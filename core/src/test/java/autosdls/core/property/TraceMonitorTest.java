package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

/** {@code autosdls monitor}: the catalogue stepped over a recorded trace. */
class TraceMonitorTest {

    static final Map<String, String> INIT = Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active");

    static String line(int query, String in, String out) {
        return "#" + query + " " + in + " -> " + in.replace(" ", "") + " => STATUS 0 X -> " + out;
    }

    @Test
    void parsesQueriesAndAbstractSymbols() {
        TraceMonitor.Trace t = TraceMonitor.parse(List.of(
                "Learned by autosdls (a header line, ignored)",
                line(1, "REKEY_SA(SPI_1, KEY_A)", "OK"),
                line(1, "START_SA(SPI_1)", "OK"),
                line(2, "STOP_SA(SPI_1)", "SA_INVALID_STATE"),
                "#3 START_SA(SPI_1) -> START_SA(SPI_1) => REFUSED reserved carrier SPI -> REFUSED"));
        assertEquals(3, t.queries().size());
        assertEquals(4, t.steps());
        assertEquals(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)"), t.queries().get(0).inputs());
        assertEquals(List.of("OK", "OK"), t.queries().get(0).outputs());
        assertEquals(List.of("REFUSED"), t.queries().get(2).outputs());
        assertEquals(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)"), t.inputs());
        assertTrue(t.outputs().containsAll(List.of("OK", "SA_INVALID_STATE", "REFUSED", "NO_RESPONSE")));
    }

    @Test
    void reportsTheFirstBadWitnessAndResetsAtEveryQuery() throws Exception {
        List<PropertySpec> catalogue = PropertyCatalogueTest.catalogue();
        // #1 is the happy path; #2 starts the SA from Unkeyed and is accepted: SA-G1.r's guard, violated on
        // the implementation (a trace is an observation); #3 rekeys from Unkeyed again — fine after the
        // reset, a violation of SA-G3.r only if query state leaked across the recorded RESET.
        TraceMonitor.Trace t = TraceMonitor.parse(List.of(
                line(1, "REKEY_SA(SPI_1, KEY_A)", "OK"),
                line(1, "START_SA(SPI_1)", "OK"),
                line(1, "STOP_SA(SPI_1)", "OK"),
                line(2, "START_SA(SPI_1)", "OK"),
                line(2, "START_SA(SPI_1)", "OK"),
                line(3, "REKEY_SA(SPI_1, KEY_A)", "OK")));
        TraceMonitor.Result r = TraceMonitor.check(t, catalogue, INIT);
        assertEquals(Verdict.VIOLATED, r.report().verdict("SA-G1.r"));
        assertEquals(Verdict.HOLDS, r.report().verdict("SA-G3.r"), "the reset at #3 must be honoured");
        assertEquals(Verdict.HOLDS, r.report().verdict("SA-HAPPY"));
        assertEquals(Verdict.NOT_APPLICABLE, r.report().verdict("SA-G5.r"), "CREATE_SA is not in the trace");
        Finding f = r.report().findings().get("SA-G1.r").get(0);
        assertEquals(List.of("START_SA(SPI_1)"), f.inputs());
        assertEquals(List.of("OK"), f.outputs());
        assertEquals("Unkeyed --START_SA(SPI_1)/OK-> BAD", f.edge());
        assertTrue(f.confirmedOnSut(), "a recorded observation is confirmed by construction");
        TraceMonitor.Tripped x = r.tripped().get("SA-G1.r");
        assertEquals(1, x.queries());
        assertEquals(2, x.firstQuery());
        assertEquals(1, x.atStep());
        assertEquals(Map.of("SA-G1.r", x), r.tripped());
    }

    @Test
    void agreesWithTheModelCheckerOnALearnedRunsTrace() throws Exception {
        // The trace the gate-A0 model was learned from exercises every monitor the model violates
        // (every BBC witness was replayed on the SUT), and cannot violate one the model does not:
        // same MonitorDfa semantics, same two-pass order, same initial states.
        List<PropertySpec> catalogue = PropertyCatalogueTest.catalogue();
        CompactMealy<String, String> m = ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
        List<String> inputs = new java.util.ArrayList<>(m.getInputAlphabet());
        CheckReport onModel = PropertyChecker.check(m, inputs, PropertyChecker.outputsOf(m, inputs), catalogue, INIT);
        TraceMonitor.Trace t = TraceMonitor.parse(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls_trace.log"));
        TraceMonitor.Result onTrace = TraceMonitor.check(t, catalogue, INIT);
        assertEquals(6281, t.queries().size());
        assertEquals(onModel.verdicts(), onTrace.report().verdicts());
        for (Finding f : onTrace.report().allFindings()) {
            assertTrue(f.confirmedOnSut());
            assertEquals(m.computeOutput(f.inputs()).asList(), f.outputs(), "the model reproduces the trace's witness " + f.trace());
        }
    }
}
