package autosdls.core.stress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintStream;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterDescriptor;
import autosdls.core.Repo;
import autosdls.core.ltsmin.StateLabels;
import autosdls.core.report.ModelIO;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

/**
 * Hermetic acceptance test of {@code notes/improvements.md §5}: a simulated SUT that answers as
 * the model does for the first N-1 repetitions of one input and differently at the N-th must be
 * reported on exactly that input, at exactly i = N.
 */
class RepetitionOracleTest {

    static final String INPUT = "CREATE_SA(SPI_1)"; // a self-loop of the initial state of gate-A0
    static final PrintStream QUIET = new PrintStream(PrintStream.nullOutputStream());

    /** Wraps a simulator; the N-th application of {@code input} within a query (and later ones) answers ERROR. */
    static final class FlippingSUL implements SUL<String, String> {
        private final SUL<String, String> inner;
        private final String input;
        private final int n;
        private int count;

        FlippingSUL(SUL<String, String> inner, String input, int n) {
            this.inner = inner;
            this.input = input;
            this.n = n;
        }

        @Override public void pre() { count = 0; inner.pre(); }
        @Override public void post() { inner.post(); }

        @Override
        public String step(String s) {
            String out = inner.step(s);
            if (s.equals(input) && ++count >= n) {
                return "ERROR";
            }
            return out;
        }
    }

    static final String CONT = "REKEY_SA(SPI_1, KEY_A)"; // a valid continuation from the initial state

    static CompactMealy<String, String> gateA0() throws Exception {
        return ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-A0/cryptolib_sdls.dot"));
    }

    /**
     * Models a resource leak whose rejection code never changes: {@code leak} always answers as the
     * model (no repeat-divergence), but once it has been applied {@code n} times within a query, a
     * later valid {@code cont} degrades to ERROR — the loss-of-service a constant code hides.
     */
    static final class LeakSUL implements SUL<String, String> {
        private final SUL<String, String> inner;
        private final String leak;
        private final String cont;
        private final int n;
        private int count;

        LeakSUL(SUL<String, String> inner, String leak, String cont, int n) {
            this.inner = inner;
            this.leak = leak;
            this.cont = cont;
            this.n = n;
        }

        @Override public void pre() { count = 0; inner.pre(); }
        @Override public void post() { inner.post(); }

        @Override
        public String step(String s) {
            String out = inner.step(s);
            if (s.equals(leak)) {
                count++;
            }
            return s.equals(cont) && count >= n ? "ERROR" : out;
        }
    }

    @Test
    void cleanSimulatorReportsNothing() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, new MealySimulatorSUL<>(m), RepetitionOracle.Options.all(64), QUIET);
        assertTrue(r.divergences().isEmpty(), r.divergences().toString());
        assertEquals(24, r.selfLoops());
        assertEquals(24, r.tested());
        assertEquals(0, r.skippedSink());
        assertEquals(0, r.statesSkippedDrift());
        assertEquals(24, r.resets());
        assertEquals(24L * 64 + accessSymbols(m, inputs), r.steps());
    }

    @Test
    void detectsTheFlipAtExactlyN() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        int n = 5;
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, new FlippingSUL(new MealySimulatorSUL<>(m), INPUT, n),
                RepetitionOracle.Options.all(64), QUIET);

        Map<Integer, List<String>> access = StateLabels.accessSequences(m, inputs);
        long loopsOnInput = m.getStates().stream().filter(s -> s.equals(m.getSuccessor(s, INPUT))).count();
        assertTrue(loopsOnInput >= 1);
        assertEquals(loopsOnInput, r.divergences().size(), r.divergences().toString());
        for (RepetitionOracle.Divergence d : r.divergences()) {
            assertEquals(INPUT, d.input());
            assertEquals("ERROR", d.got());
            assertEquals(m.getOutput(d.state(), INPUT), d.expected());
            assertEquals(access.get(d.state()), d.access());
            int inAccess = Collections.frequency(d.access(), INPUT);
            assertEquals(n - inAccess, d.repetitions(), d.toString());
        }
        // the initial state: empty access sequence, so the flip is seen at exactly i = N
        RepetitionOracle.Divergence initial = r.divergences().stream()
                .filter(d -> d.state() == m.getInitialState()).findFirst().orElseThrow();
        assertEquals(n, initial.repetitions());
        assertEquals("RESET · " + INPUT + " × " + n, initial.reproduction());
        assertEquals(0, r.statesSkippedDrift());
    }

    @Test
    void inputFilterAndBoundAreRespected() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        int n = 5;
        SUL<String, String> sut = new FlippingSUL(new MealySimulatorSUL<>(m), INPUT, n);

        RepetitionOracle.Result filtered = RepetitionOracle.run(m, inputs, sut,
                new RepetitionOracle.Options(64, i -> !i.equals(INPUT), null, null), QUIET);
        assertTrue(filtered.divergences().isEmpty());
        assertEquals(24 - 1, filtered.selfLoops());

        RepetitionOracle.Result bounded = RepetitionOracle.run(m, inputs, sut, RepetitionOracle.Options.all(n - 1), QUIET);
        assertTrue(bounded.divergences().isEmpty(), "k < N must not see the flip");

        RepetitionOracle.Result oneState = RepetitionOracle.run(m, inputs, sut,
                new RepetitionOracle.Options(64, null, java.util.Set.of(m.getInitialState()), Map.of(m.getInitialState(), Map.of("sa_lifecycle", "Unkeyed"))), QUIET);
        assertEquals(1, oneState.divergences().size());
        assertEquals(Map.of("sa_lifecycle", "Unkeyed"), oneState.divergences().get(0).readout());
    }

    @Test
    void driftedStatesAreSkippedNotReported() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        // Mutant SUT: REKEY_SA answers differently from the very first application, so every state
        // reached through REKEY_SA drifts on replay; the initial state still gets tested.
        CompactMealy<String, String> mutant = ModelIO.relabelInputs(m, m.getInputAlphabet(), s -> s);
        String rekey = "REKEY_SA(SPI_1, KEY_A)";
        Integer init = mutant.getInitialState();
        mutant.setTransition(init, rekey, mutant.getSuccessor(init, rekey), "SA_INVALID_STATE");

        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, new MealySimulatorSUL<>(mutant), RepetitionOracle.Options.all(8), QUIET);
        Map<Integer, List<String>> access = StateLabels.accessSequences(m, inputs);
        long viaRekey = access.values().stream().filter(a -> !a.isEmpty() && a.get(0).equals(rekey)).count();
        assertTrue(viaRekey >= 1);
        assertEquals(viaRekey, r.statesSkippedDrift());
        // the initial state's own self-loops are untouched by the mutant, so nothing is reported
        assertTrue(r.divergences().isEmpty(), r.divergences().toString());
        assertEquals(m.size() - viaRekey, r.tested() == 0 ? 0 : m.getStates().stream()
                .filter(s -> access.get(s).isEmpty() || !access.get(s).get(0).equals(rekey)).count());
    }

    @Test
    void continuationProbeDetectsServiceDegradationWithConstantRejectionCode() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        int n = 10;
        // CREATE keeps answering the model's code (no repeat-divergence), but after n CREATEs the
        // valid continuation REKEY degrades to ERROR.
        SUL<String, String> sut = new LeakSUL(new MealySimulatorSUL<>(m), INPUT, CONT, n);
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, sut,
                RepetitionOracle.Options.all(64), List.of(CONT), QUIET);

        long loopsOnCreate = m.getStates().stream().filter(s -> s.equals(m.getSuccessor(s, INPUT))).count();
        assertTrue(loopsOnCreate >= 1);
        assertEquals(loopsOnCreate, r.divergences().size(), r.divergences().toString());
        for (RepetitionOracle.Divergence d : r.divergences()) {
            assertEquals("continuation", d.kind());
            assertEquals(INPUT, d.input());          // the repeated op that caused the degradation
            assertEquals(CONT, d.continuationStep()); // the valid op that failed afterwards
            assertEquals("ERROR", d.got());
            assertEquals(64, d.repetitions());        // k reps preceded the continuation
            assertTrue(d.reproduction().contains(INPUT + " × 64 · " + CONT), d.reproduction());
        }
    }

    @Test
    void reproductionIncludesTheWholeContinuationPrefix() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        SUL<String, String> sut = new LeakSUL(new MealySimulatorSUL<>(m), INPUT, CONT, 10);
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, sut,
                RepetitionOracle.Options.all(10), List.of(INPUT, CONT, "START_SA(SPI_1)"), QUIET);
        RepetitionOracle.Divergence d = r.divergences().stream()
                .filter(f -> f.access().isEmpty()).findFirst().orElseThrow();
        assertEquals(List.of(INPUT, CONT), d.continuation());
        assertEquals("RESET · " + INPUT + " × 10 · " + INPUT + " · " + CONT, d.reproduction());
        assertEquals(List.of(INPUT, CONT), d.toJson().get("continuation"));
    }

    @Test
    void continuationProbeStaysCleanBelowThresholdAndWhenAbsent() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        int n = 10;
        SUL<String, String> sut = new LeakSUL(new MealySimulatorSUL<>(m), INPUT, CONT, n);

        // Benign control: k < n, so the continuation never degrades.
        RepetitionOracle.Result below = RepetitionOracle.run(m, inputs, sut,
                RepetitionOracle.Options.all(n - 1), List.of(CONT), QUIET);
        assertTrue(below.divergences().isEmpty(), "k < n must not degrade the continuation");

        // No continuation supplied: the probe does not run, so nothing is reported even at k >= n.
        RepetitionOracle.Result noCont = RepetitionOracle.run(m, inputs, sut, RepetitionOracle.Options.all(64), QUIET);
        assertTrue(noCont.divergences().isEmpty(), "without a continuation the probe must not fire");
    }

    /**
     * A counter-filling SUT for {@code --k auto}: {@code fill} starts at 2 and grows by 1 per
     * application of {@code input} (the M&C-log shape), the output never changes, and a
     * {@code bound} invariant at 5 declares the capacity. Readouts are served like the adapter's
     * OBSERVE: the fields this SUT model declares, nothing else.
     */
    static final class FillingSUL implements autosdls.adapter.ReadoutSUL {
        private final SUL<String, String> inner;
        private final String input;
        private final Map<String, Long> fields = new java.util.HashMap<>();
        private final int perStep;

        FillingSUL(SUL<String, String> inner, String input, int perStep) {
            this.inner = inner;
            this.input = input;
            this.perStep = perStep;
        }

        @Override public void pre() { fields.clear(); fields.put("fill", 2L); inner.pre(); }
        @Override public void post() { inner.post(); }

        @Override
        public String step(String s) {
            String out = inner.step(s);
            if (s.equals(input)) {
                fields.merge("fill", (long) perStep, Long::sum);
            }
            return out;
        }

        @Override
        public Map<String, String> readout() {
            Map<String, String> ro = new java.util.LinkedHashMap<>();
            fields.forEach((k, v) -> ro.put(k, String.valueOf(v)));
            return ro;
        }
    }

    private static AdapterDescriptor.Invariant bound(String id, String field, long limit) {
        return new AdapterDescriptor.Invariant(id, "bound", List.of(field), null, limit, 0, field + " within " + limit);
    }

    @Test
    void autoKProbesThePredictedTripAndRecordsTheGuardLevelFinding() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        // fill: 2 +1/rep, bound 5 => k* = 3, first trip at rep 4 (fill = 6 > 5); output never changes.
        FillingSUL sut = new FillingSUL(new MealySimulatorSUL<>(m), INPUT, 1);
        RepetitionOracle.Options o = new RepetitionOracle.Options(0, i -> i.equals(INPUT),
                java.util.Set.of(m.getInitialState()), null, true, List.of(bound("FILL-BOUND", "fill", 5)));
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, sut, o, QUIET);

        assertTrue(r.divergences().isEmpty(), "the output never changes: no model-visible divergence");
        assertEquals(1, r.invariantTrips().size(), r.invariantTrips().toString());
        RepetitionOracle.InvariantTrip t = r.invariantTrips().get(0);
        assertEquals("FILL-BOUND", t.id());
        assertEquals(4, t.repetition(), "the trip is at k* + 1, not found by a sweep");
        assertEquals("6", t.readoutEvidence().get("fill"), "the readout that broke the bound is the evidence");
        assertEquals("RESET · " + INPUT + " × 4", t.reproduction());

        assertEquals(1, r.counters().size());
        assertEquals(INPUT, r.counters().get(0).input());
        assertEquals(4, r.counters().get(0).probeK(), "the probe budget is the first predicted trip, k* + 1");
        CycleArithmetic.Counter c = r.counters().get(0).counters().get(0);
        assertEquals(2, c.init());
        assertEquals(1, c.delta());
        assertEquals(3, c.kStar());
        assertEquals(4, c.firstTrip());
        assertEquals("FILL-BOUND", c.source());
        // the probe budget was the prediction, not a sweep: from the initial state (empty access)
        // the SUT saw 2 inference applications + the 4-repetition probe, nothing more
        assertEquals(6, r.steps(), () -> "steps = inference (2) + probe (4), not a 64 sweep: " + r.steps());
        assertTrue(r.toJson().get("invariant_trips") instanceof List<?> l && l.size() == 1);
    }

    @Test
    void autoKWrongWayMonotoneTripsAtTheFirstApplication() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        // A monotone (down) invariant on a field that only grows: broken from the first
        // application — k* = 0, and the seeded probe readout makes the trip register at rep 1.
        FillingSUL sut = new FillingSUL(new MealySimulatorSUL<>(m), INPUT, 1);
        AdapterDescriptor.Invariant down = new AdapterDescriptor.Invariant("M", "monotone",
                List.of("fill"), "down", 0, 0, "fill must not grow");
        RepetitionOracle.Options o = new RepetitionOracle.Options(0, i -> i.equals(INPUT),
                java.util.Set.of(m.getInitialState()), null, true, List.of(down));
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, sut, o, QUIET);

        assertTrue(r.divergences().isEmpty());
        assertEquals(1, r.invariantTrips().size());
        assertEquals(1, r.invariantTrips().get(0).repetition());
        assertEquals("M", r.invariantTrips().get(0).id());
        CycleArithmetic.Counter c = r.counters().get(0).counters().get(0);
        assertEquals(0, c.kStar());
        assertEquals(1, c.firstTrip());
    }

    @Test
    void autoKUnboundedCycleRecordsTheNoteAndProbesOnlyShallowly() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        // A monotone (up) invariant on a field that grows, as declared, with no bound: an
        // unbounded monotone cycle — the counter is the robustness note, no k* exists, the probe
        // runs only the shallow 2-repetition confirmation.
        FillingSUL sut = new FillingSUL(new MealySimulatorSUL<>(m), INPUT, 1);
        AdapterDescriptor.Invariant up = new AdapterDescriptor.Invariant("U", "monotone",
                List.of("fill"), "up", 0, 0, "fill may grow");
        RepetitionOracle.Options o = new RepetitionOracle.Options(0, i -> i.equals(INPUT),
                java.util.Set.of(m.getInitialState()), null, true, List.of(up));
        RepetitionOracle.Result r = RepetitionOracle.run(m, inputs, sut, o, QUIET);

        assertTrue(r.divergences().isEmpty());
        assertTrue(r.invariantTrips().isEmpty(), "growth respects the declared direction: nothing trips");
        assertEquals(1, r.counters().size());
        assertEquals(2, r.counters().get(0).probeK());
        CycleArithmetic.Counter c = r.counters().get(0).counters().get(0);
        assertNull(c.kStar(), "no declared bound: no arithmetic target");
        assertNull(c.firstTrip());
        assertEquals("", c.source(), "the robustness note: a resource moves and nothing bounds it");
    }

    @Test
    void autoKNeedsReadoutSulAndPerQueryInvariants() throws Exception {
        CompactMealy<String, String> m = gateA0();
        List<String> inputs = List.copyOf(m.getInputAlphabet());
        // plain SUL (no readout): rejected
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () ->
                RepetitionOracle.run(m, inputs, new MealySimulatorSUL<>(m),
                        new RepetitionOracle.Options(0, null, null, null, true, List.of(bound("B", "fill", 5))), QUIET));
        // reset_equals only (reset-scoped): no per-query template
        AdapterDescriptor.Invariant resetScoped = new AdapterDescriptor.Invariant("R", "reset_equals",
                List.of("fill"), null, 0, 0, "reset soundness");
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () ->
                RepetitionOracle.run(m, inputs, new FillingSUL(new MealySimulatorSUL<>(m), INPUT, 1),
                        new RepetitionOracle.Options(0, null, null, null, true, List.of(resetScoped)), QUIET));
    }

    private static long accessSymbols(CompactMealy<String, String> m, List<String> inputs) {
        Map<Integer, List<String>> access = StateLabels.accessSequences(m, inputs);
        long total = 0;
        for (Integer s : m.getStates()) {
            long loops = inputs.stream().filter(i -> s.equals(m.getSuccessor(s, i))).count();
            total += loops * access.get(s).size();
        }
        return total;
    }
}
