package autosdls.core.stress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import autosdls.adapter.AdapterDescriptor;

/**
 * {@link CycleArithmetic}: the bound/conservation/monotone templates over three readouts (before,
 * after the first and after the second application) become a targeted {@code k*} instead of a
 * 1..64 sweep. Driven by the CryptoLib M&C-log shape the invariants were seeded for: a 50-entry
 * log filled at +1 per rejected directive, whose per-event bookkeeping also breaks the
 * rs + log_count = 50 capacity law from the first logged event (rs += 255).
 */
class CycleArithmeticTest {

    private static AdapterDescriptor.Invariant inv(String id, String template, List<String> fields,
                                                   String direction, Long limit, Long value) {
        return new AdapterDescriptor.Invariant(id, template, fields, direction,
                limit == null ? 0 : limit, value == null ? 0 : value, "m");
    }

    /** Post-init readouts of the M&C log: 2 STARTUP events, 48 remaining, then +1/+255 per event. */
    private static Map<String, String> ro(int logCount, int rs) {
        return Map.of("log_count", String.valueOf(logCount), "rs", String.valueOf(rs), "pkt_length", "0");
    }

    @Test
    void boundGivesTheLastInBoundsRepetitionAndTheFirstTrip() {
        List<AdapterDescriptor.Invariant> invs = List.of(inv("MC-LOG-BOUND", "bound", List.of("log_count"), null, 50L, null));
        // r0: log_count=2; r1/r2: 3/4 — delta 1 per application.
        List<CycleArithmetic.Counter> cs = CycleArithmetic.infer(ro(2, 48), ro(3, 303), ro(4, 558), invs);
        assertEquals(1, cs.size());
        CycleArithmetic.Counter c = cs.get(0);
        assertEquals("log_count", c.field());
        assertEquals(2, c.init());
        assertEquals(1, c.delta());
        assertEquals(50, c.limit());
        assertEquals(48, c.kStar(), "k* = ceil((50-2)/1) = 48 = the 48 in-bounds repetitions");
        assertEquals(49, c.firstTrip(), "the 49th advancing directive is the first OOB write");
        assertEquals("MC-LOG-BOUND", c.source());
        assertEquals(49, CycleArithmetic.probeK(cs), "probe exactly to the first predicted trip");
    }

    @Test
    void brokenConservationTripsAtTheFirstApplication() {
        List<AdapterDescriptor.Invariant> invs = List.of(
                inv("MC-RS-CONSERVATION", "conservation", List.of("rs", "log_count"), null, null, 50L));
        // rs +255 and log_count +1 per event: the sum moves, the law breaks at rep 1.
        List<CycleArithmetic.Counter> cs = CycleArithmetic.infer(ro(2, 48), ro(3, 303), ro(4, 558), invs);
        assertEquals(2, cs.size());
        for (CycleArithmetic.Counter c : cs) {
            assertNull(c.limit(), "no arithmetic bound: the implied limit holds only while the law holds");
            assertEquals(0, c.kStar());
            assertEquals(1, c.firstTrip());
        }
        assertTrue(CycleArithmetic.probeK(cs) >= 2, "a rep-1 verdict needs the probe to reach rep 1");
    }

    @Test
    void monotoneWrongWayIsAFirstRepetitionVerdictAndRightWayWithoutBoundIsUnbounded() {
        AdapterDescriptor.Invariant down = inv("RS-MONOTONE", "monotone", List.of("rs"), "down", null, null);
        // rs grows: the declared direction is violated from rep 1.
        assertEquals(0, CycleArithmetic.infer(ro(2, 48), ro(3, 303), ro(4, 558), List.of(down)).get(0).kStar());
        // rs shrinks by 1 per application, as declared, and nothing bounds it: unbounded monotone cycle.
        List<CycleArithmetic.Counter> cs = CycleArithmetic.infer(ro(2, 48), ro(2, 47), ro(2, 46), List.of(down));
        assertEquals(1, cs.size());
        assertNull(cs.get(0).kStar());
        assertNull(cs.get(0).firstTrip());
        assertEquals("", cs.get(0).source(), "no invariant supplies a bound — the robustness note");
        // ... but a bound invariant on the same field wins over the unbounded note: the fill gets its k*.
        List<AdapterDescriptor.Invariant> both = List.of(down, inv("RS-BOUND", "bound", List.of("rs"), null, 60L, null));
        cs = CycleArithmetic.infer(ro(2, 48), ro(3, 303), ro(4, 558), both);
        assertEquals(2, cs.size(), "the growth violates the monotone AND fills toward the bound: both counters");
        assertTrue(cs.stream().allMatch(x -> x.kStar() == 0), "48 + 255 > 60 already at the first event");
        // a draining field under an upper bound never trips it: no target, no note.
        assertTrue(CycleArithmetic.infer(ro(2, 48), ro(2, 47), ro(2, 46), List.of(
                down, inv("RS-BOUND", "bound", List.of("rs"), null, 44L, null))).isEmpty());
    }

    @Test
    void absentNonNumericOrStillFieldsLeaveNoCounter() {
        List<AdapterDescriptor.Invariant> invs = List.of(
                inv("MC-LOG-BOUND", "bound", List.of("log_count"), null, 50L, null));
        assertTrue(CycleArithmetic.infer(Map.of("rs", "48"), Map.of("rs", "303"), Map.of("rs", "558"), invs).isEmpty(),
                "field absent from the readout: NOT_APPLICABLE");
        assertTrue(CycleArithmetic.infer(ro(2, 48), ro(2, 48), ro(2, 48), invs).isEmpty(),
                "delta 0: the loop does not fill anything");
        assertTrue(CycleArithmetic.infer(ro(2, 48), Map.of("log_count", "+"), Map.of("log_count", "+"), invs).isEmpty(),
                "labelled value: skipped");
        assertTrue(CycleArithmetic.infer(ro(2, 48), ro(3, 303), ro(4, 558),
                List.of(inv("MC-PKTLEN-RESET", "reset_equals", List.of("pkt_length"), null, null, null))).isEmpty(),
                "reset_equals is reset-scoped: no per-repetition reading");
        assertEquals(0, CycleArithmetic.probeK(List.of()), "no counters: no probe");
    }
}
