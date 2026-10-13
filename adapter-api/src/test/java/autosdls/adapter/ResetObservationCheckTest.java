package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

/**
 * Generic reset/observation fixtures (Task 2), anchored beside {@link AdapterSULTest} and
 * {@link ConformanceKitTest}. Each faulty adapter is an inline bash harness speaking PROTOCOL.md v1
 * with one deliberate defect, so the check is exercised against independently specified faulty and
 * corrected fixtures before any live result is trusted.
 */
class ResetObservationCheckTest {

    // A correct reference harness: a 3-state SA lifecycle whose RESET restores Unkeyed and whose
    // OBSERVE does not perturb state. Matches adapters/template/harness/fake-harness.sh in spirit.
    private static final String CORRECT = """
            set -u; state=unkeyed
            step() { case "${1%%(*}" in
              REKEY_SA) [ "$state" = unkeyed ] && { state=keyed; echo 'STATUS 0'; } || echo 'STATUS -57';;
              START_SA) [ "$state" = keyed ] && { state=operational; echo 'STATUS 0'; } || echo 'STATUS -57';;
              STOP_SA) [ "$state" = operational ] && { state=keyed; echo 'STATUS 0'; } || echo 'STATUS -57';;
              EXPIRE_SA) [ "$state" = keyed ] && { state=unkeyed; echo 'STATUS 0'; } || echo 'STATUS -57';;
              *) echo 'STATUS -1';; esac; }
            obs() { case "$state" in unkeyed) echo 'FSR sa_state=1';; keyed) echo 'FSR sa_state=2';; *) echo 'FSR sa_state=3';; esac; }
            while IFS= read -r line; do set -- $line; case "${1:-}" in
              HELLO) echo 'AUTOSDLS 1 t';; CAPS) echo 'CAPS REKEY_SA(SPI_1,KEY_A) START_SA(SPI_1) STOP_SA(SPI_1) EXPIRE_SA(SPI_1)';;
              RESET) state=unkeyed; echo OK;; STEP) step "$2";; OBSERVE) obs;; QUIT) echo BYE; exit 0;; *) echo 'ERROR';; esac; done
            """;

    // Defect: RESET does NOT restore state. A history that reaches Operational survives the reset.
    private static final String PARTIAL_RESET = CORRECT.replace("RESET) state=unkeyed; echo OK;;", "RESET) echo OK;;");

    // Defect: OBSERVE advances the lifecycle (a perturbing readout).
    private static final String PERTURBING_OBSERVE = CORRECT.replace(
            "obs() { case \"$state\" in unkeyed) echo 'FSR sa_state=1';; keyed) echo 'FSR sa_state=2';; *) echo 'FSR sa_state=3';; esac; }",
            "obs() { case \"$state\" in unkeyed) echo 'FSR sa_state=1'; state=keyed;; keyed) echo 'FSR sa_state=2'; state=operational;; *) echo 'FSR sa_state=3';; esac; }");

    private static Supplier<LineProtocolAdapter> harness(String script) {
        return () -> new LineProtocolAdapter(List.of("bash", "-c", script), "t");
    }

    private static final List<String> CONTINUATION = List.of("REKEY_SA(SPI_1,KEY_A)", "START_SA(SPI_1)");
    private static final List<List<String>> HISTORIES = List.of(
            List.of("REKEY_SA(SPI_1,KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)"), // reaches Operational then back
            List.of("REKEY_SA(SPI_1,KEY_A)", "START_SA(SPI_1)"),                    // left Operational
            List.of("STOP_SA(SPI_1)", "STOP_SA(SPI_1)"));                           // repeated rejected op

    @Test
    void correctResetPassesEveryHistory() {
        List<ResetObservationCheck.Check> checks = ResetObservationCheck.run(harness(CORRECT), CONTINUATION, HISTORIES);
        assertTrue(ResetObservationCheck.allPassed(checks), checks.toString());
        assertEquals(2 + HISTORIES.size(), checks.size()); // reference + observe-idempotent + one per history
    }

    @Test
    void detectsPartialReset() {
        List<ResetObservationCheck.Check> checks = ResetObservationCheck.run(harness(PARTIAL_RESET), CONTINUATION, HISTORIES);
        assertFalse(ResetObservationCheck.allPassed(checks), checks.toString());
        // The Operational-leaving histories must be flagged; the readout survives the no-op reset.
        assertTrue(checks.stream().anyMatch(c -> c.id().startsWith("reset-after") && !c.passed()
                && c.detail().contains("sa_state=3")), checks.toString());
    }

    @Test
    void detectsPerturbingObserve() {
        List<ResetObservationCheck.Check> checks = ResetObservationCheck.run(harness(PERTURBING_OBSERVE), CONTINUATION, HISTORIES);
        assertFalse(ResetObservationCheck.allPassed(checks), checks.toString());
        assertTrue(checks.stream().anyMatch(c -> c.id().equals("observe-idempotent") && !c.passed()), checks.toString());
    }

    @Test
    void missingReadoutFieldStaysUnavailable() {
        // A declared field maps a present value; an absent field must not fabricate a valid state.
        AdapterDescriptor.Readout r = new AdapterDescriptor.Readout("sa_state", java.util.Map.of("1", "Unkeyed", "3", "Operational"));
        assertEquals("Operational", r.stateOf(AdapterDescriptor.parseObserve("FSR alarm=0 sa_state=3")));
        assertEquals("Unkeyed", r.stateOf(AdapterDescriptor.parseObserve("FSR sa_state=1")));
        assertNull(r.stateOf(AdapterDescriptor.parseObserve("FSR alarm=0")));          // field absent -> unavailable
        assertNull(r.stateOf(AdapterDescriptor.parseObserve("UNSUPPORTED")));          // not an FSR line -> empty map
        assertNull(r.stateOf(AdapterDescriptor.parseObserve("FSR sa_state=9")));       // unmapped value -> unavailable
    }
}
