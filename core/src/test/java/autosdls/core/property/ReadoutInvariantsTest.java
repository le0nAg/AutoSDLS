package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import autosdls.adapter.AdapterDescriptor;

/**
 * {@link ReadoutInvariants}: the typed sanity templates over OBSERVE readouts, driven by the
 * CryptoLib M&C-log shape they were seeded for — a 50-entry log whose per-event bookkeeping
 * breaks its own capacity contract (rs grows by 255 per logged event instead of shrinking by
 * 1, so rs + log_count stops summing to 50 at the first event and the write index eventually
 * passes 50), plus reset soundness of a field the re-init path does not rebuild.
 */
class ReadoutInvariantsTest {

    private static AdapterDescriptor.Invariant inv(String id, String template, String field,
                                                   String direction, long limit, long value) {
        List<String> fields = "conservation".equals(template) ? List.of("rs", "log_count") : List.of(field);
        return new AdapterDescriptor.Invariant(id, template, fields, direction, limit, value, "m");
    }

    /** The cryptolib seeds: post-init log (2 used, 48 remaining), fill bound, reset soundness. */
    private static ReadoutInvariants seeds() {
        return new ReadoutInvariants(List.of(
                inv("MC-LOG-BOUND", "bound", "log_count", null, 50, 0),
                inv("MC-RS-CONSERVATION", "conservation", null, null, 0, 50),
                inv("MC-RKTLEN-RESET", "reset_equals", "pkt_length", null, 0, 0)));
    }

    private static Map<String, String> ro(int logCount, int rs, String pktLength) {
        return Map.of("log_count", String.valueOf(logCount), "rs", String.valueOf(rs), "pkt_length", pktLength);
    }

    @Test
    void conservationHoldsAfterInitAndEraseBreaksAtFirstLoggedEvent() {
        ReadoutInvariants iv = seeds();
        assertTrue(iv.atReset(ro(2, 48, "0")).isEmpty(), "post-init: 48 + 2 = 50");
        assertTrue(iv.atReset(ro(0, 50, "0")).isEmpty(), "after ERASE_LOG: 50 + 0 = 50 (restore is legitimate)");
        List<ReadoutInvariants.Violation> v = iv.atStep(ro(3, 303, "0"));
        assertEquals(1, v.size(), "first logged event: 303 + 3 != 50");
        assertEquals("MC-RS-CONSERVATION", v.get(0).id());
        assertTrue(iv.atStep(ro(4, 558, "0")).isEmpty(), "tripped once; later readouts carry no new evidence");
    }

    @Test
    void boundHoldsAtLimitAndFiresPastIt() {
        ReadoutInvariants iv = new ReadoutInvariants(List.of(inv("MC-LOG-BOUND", "bound", "log_count", null, 50, 0)));
        assertTrue(iv.atStep(ro(50, 0, "0")).isEmpty(), "50 is the last in-bounds index (<=, not <)");
        List<ReadoutInvariants.Violation> v = iv.atStep(ro(51, 0, "0"));
        assertEquals(1, v.size());
        assertEquals("bound", v.get(0).template());
    }

    @Test
    void monotoneComparesWithinAQueryOnly() {
        ReadoutInvariants iv = new ReadoutInvariants(List.of(inv("M", "monotone", "rs", "down", 0, 0)));
        assertTrue(iv.atStep(ro(0, 48, "0")).isEmpty(), "first step has no previous");
        assertTrue(iv.atStep(ro(0, 47, "0")).isEmpty(), "shrinking is the declared way");
        assertEquals(1, iv.atStep(ro(0, 302, "0")).size(), "rs += 255 at a logged event grows it");
        // a fresh query: the restore at RESET must not be read as growth
        ReadoutInvariants fresh = new ReadoutInvariants(List.of(inv("M", "monotone", "rs", "down", 0, 0)));
        fresh.atStep(ro(0, 47, "0"));
        fresh.atReset(ro(0, 48, "0"));
        assertTrue(fresh.atStep(ro(0, 48, "0")).isEmpty(), "previous cleared at RESET: 48 -> 48 is fine");
        assertEquals("up", inv("U", "monotone", "x", "up", 0, 0).direction(), "the other direction parses");
    }

    @Test
    void resetEqualsBaselinesTheFirstPostResetValueAndFiresOnAnyLaterDifference() {
        ReadoutInvariants iv = new ReadoutInvariants(List.of(inv("R", "reset_equals", "pkt_length", null, 0, 0)));
        assertTrue(iv.atReset(ro(0, 48, "13")).isEmpty(), "first post-RESET OBSERVE is the baseline");
        assertTrue(iv.atReset(ro(0, 48, "13")).isEmpty(), "same value: sound");
        List<ReadoutInvariants.Violation> v = iv.atReset(ro(0, 48, "17"));
        assertEquals(1, v.size());
        assertEquals("R", v.get(0).id());
        assertEquals("17", v.get(0).readout().get("pkt_length"), "the readout that broke it is the evidence");
    }

    @Test
    void absentOrNonNumericFieldsLeaveTemplatesUnEvaluated() {
        ReadoutInvariants iv = seeds();
        assertTrue(iv.atStep(Map.of("sa_state", "2")).isEmpty(), "fields absent: NOT_APPLICABLE");
        assertTrue(iv.atStep(Map.of("log_count", "3", "rs", "+", "pkt_length", "0")).isEmpty(), "labelled value: skipped");
        assertEquals(2, iv.atStep(Map.of("log_count", "60", "rs", "0", "pkt_length", "0")).size(),
                "present fields evaluated; one readout can trip several templates");
    }
}
