package autosdls.core.stress;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterDescriptor;

/**
 * Black-box counter acceleration for {@code stress --k auto} (roadmap phase 4): a self-loop whose
 * every application moves a readout field by a deterministic delta fills or drains that field at
 * an arithmetic rate, so the repetition count at which an adapter-declared invariant trips can be
 * <em>computed</em> instead of swept. The ingredients are all observable: the field in the OBSERVE
 * readout, the per-application delta (inferred by double execution in the same control state — the
 * two readouts after the first and second application differ by exactly one application's effect),
 * and a bound from the adapter's {@code invariants:} ({@code bound} limit, or the fixed sum of a
 * {@code conservation}). {@code k* = floor((limit − init) / delta)} is the last in-bounds
 * repetition (the roadmap's {@code ceil} shorthand, exact for the M&C log's (50−2)/1 = 48);
 * the invariant trips at {@code k* + 1} — the minimal witness, probed directly instead of 1..64.
 *
 * <p>Templates without bound arithmetic still contribute their first-repetition verdicts:
 * a {@code conservation} whose fields' deltas do not sum to zero, or a {@code monotone} whose
 * delta points the wrong way, is broken from the first application ({@code k* = 0}). A field
 * that moves deterministically with no invariant declaring any bound on it is reported as an
 * unbounded monotone cycle — a robustness note: the run moves a resource nothing bounds. Fields
 * outside every invariant are out of scope: the adapter declared no claim about them.
 */
public final class CycleArithmetic {

    private CycleArithmetic() {}

    /**
     * One inferred counter of one self-loop.
     *
     * @param field  the readout field that moves
     * @param init   its value before the first application (the readout after the access sequence)
     * @param delta  the per-application delta (second minus first application's readout)
     * @param limit  the {@code bound} invariant's limit; {@code null} when only an unbounded
     *               monotone/conservation template covers the field
     * @param kStar  the last in-bounds repetition ({@code floor((limit − init)/delta)}); the
     *               invariant trips at {@code kStar + 1}; {@code null} when unbounded
     * @param source the invariant id the bound comes from, or {@code ""} for the unbounded note
     */
    public record Counter(String field, long init, long delta, Long limit, Long kStar, String source) {

        /** The first repetition expected to trip the invariant; {@code null} when unbounded. */
        public Long firstTrip() {
            return kStar == null ? null : kStar + 1;
        }

        Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("field", field);
            m.put("init", init);
            m.put("delta", delta);
            m.put("limit", limit);
            m.put("k_star", kStar);
            m.put("first_trip", firstTrip());
            m.put("source", source);
            return m;
        }
    }

    /** The {@code bound}/{@code conservation}/{@code monotone} invariants, reset-scoped ones out. */
    static List<AdapterDescriptor.Invariant> perQueryInvariants(List<AdapterDescriptor.Invariant> invariants) {
        return invariants.stream().filter(i -> !"reset_equals".equals(i.template())).toList();
    }

    /**
     * Infers the counters of one self-loop from three readouts: before the first application
     * ({@code r0}), after the first ({@code r1}) and after the second ({@code r2}) — the same
     * control state, one application apart, so {@code delta = r2 − r1} per field.
     */
    static List<Counter> infer(Map<String, String> r0, Map<String, String> r1, Map<String, String> r2,
                               List<AdapterDescriptor.Invariant> invariants) {
        List<Counter> out = new ArrayList<>();
        for (AdapterDescriptor.Invariant inv : invariants) {
            switch (inv.template()) {
                case "bound" -> {
                    Long init = numeric(r0, inv.fields().get(0));
                    Long d = delta(r1, r2, inv.fields().get(0));
                    if (init == null || d == null || d <= 0) {
                        continue; // absent, non-numeric, or not growing toward the limit
                    }
                    // k* = the last in-bounds repetition: floor((limit − init)/delta). The roadmap's
                    // ceil((bound − init)/|delta|) coincides when the division is exact (the M&C log:
                    // (50−2)/1 = 48); floor is the general last-good, first trip = k* + 1.
                    long k = Math.max(0, Math.floorDiv(inv.limit() - init, d));
                    out.add(new Counter(inv.fields().get(0), init, d, inv.limit(), k, inv.id()));
                }
                case "conservation" -> {
                    String a = inv.fields().get(0);
                    String b = inv.fields().get(1);
                    Long ia = numeric(r0, a);
                    Long ib = numeric(r0, b);
                    Long da = delta(r1, r2, a);
                    Long db = delta(r1, r2, b);
                    if (ia == null || ib == null || da == null || db == null) {
                        continue;
                    }
                    if (da + db == 0) {
                        continue; // the pair conserves: the sum law holds under repetition
                    }
                    // The sum moves by da+db per application, so the capacity contract breaks at
                    // the first one — no arithmetic bound (the implied limit a <= value - b holds
                    // only while the law itself holds), the verdict is first-repetition.
                    out.add(new Counter(a, ia, da, null, 0L, inv.id()));
                    out.add(new Counter(b, ib, db, null, 0L, inv.id()));
                }
                case "monotone" -> {
                    String f = inv.fields().get(0);
                    Long init = numeric(r0, f);
                    Long d = delta(r1, r2, f);
                    if (init == null || d == null || d == 0) {
                        continue;
                    }
                    boolean wrongWay = "down".equals(inv.direction()) ? d > 0 : d < 0;
                    if (wrongWay) {
                        out.add(new Counter(f, init, d, null, 0L, inv.id())); // broken from rep 1
                    } else if (invariants.stream().noneMatch(x -> "bound".equals(x.template())
                            && x.fields().get(0).equals(f))) {
                        out.add(new Counter(f, init, d, null, null, "")); // unbounded monotone cycle
                    }
                }
                default -> { } // reset_equals: reset-scoped, no per-repetition reading
            }
        }
        return out;
    }

    /**
     * The probe budget for one self-loop: one past the last predicted first-trip, at least 2
     * (a rep-1 verdict needs the second readout to differ from the first), 0 when no counter
     * gives a target.
     */
    static int probeK(List<Counter> counters) {
        int k = 0;
        for (Counter c : counters) {
            if (c.firstTrip() != null) {
                k = Math.max(k, Math.toIntExact(c.firstTrip()));
            }
        }
        return Math.max(k, counters.isEmpty() ? 0 : 2);
    }

    private static Long numeric(Map<String, String> readout, String field) {
        String v = readout.get(field);
        if (v == null) {
            return null;
        }
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Long delta(Map<String, String> r1, Map<String, String> r2, String field) {
        Long a = numeric(r1, field);
        Long b = numeric(r2, field);
        return a == null || b == null ? null : b - a;
    }
}
