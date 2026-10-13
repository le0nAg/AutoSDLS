package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.adapter.ReadoutSUL;
import autosdls.core.Repo;
import autosdls.core.alphabet.AlphabetLoader;
import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.report.ModelIO;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.query.DefaultQuery;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Sound black-box checking ({@code equivalence.sound_bbc}): the state-equivalence closure in place
 * of the state bound, and the end-to-end run against the scripted reference harness, whose
 * readout is its whole state.
 */
class SoundBbcTest {

    @TempDir
    Path tmp;

    /** A simulator whose readout is the simulator's own state (a perfect state function) or a constant. */
    static final class ObservedSimulator implements ReadoutSUL {
        private final CompactMealy<String, String> m;
        private final boolean blind;
        private Integer cur;

        ObservedSimulator(CompactMealy<String, String> m, boolean blind) { this.m = m; this.blind = blind; }
        @Override public void pre() { cur = m.getInitialState(); }
        @Override public void post() { cur = null; }
        @Override public String step(String in) {
            String out = m.getOutput(cur, in);
            cur = m.getSuccessor(cur, in);
            return out;
        }
        @Override public Map<String, String> readout() { return blind ? Map.of("s", "?") : Map.of("s", String.valueOf(cur)); }
    }

    static final Alphabet<String> AB = Alphabets.fromList(List.of("a", "b"));

    @Test
    void closureComparesStateValuesBeyondTheIntegerCache() {
        CompactMealy<String, String> model = new CompactMealy<>(AB);
        model.addInitialState();
        for (int i = 1; i < 129; i++) model.addState();
        for (int i = 0; i < 129; i++) {
            model.addTransition(i, "a", (i + 1) % 129, "0");
            model.addTransition(i, "b", i, "0");
        }
        ObservedSimulator sim = new ObservedSimulator(model, false);
        StateEquivalenceOracle oracle = new StateEquivalenceOracle(sim, sim);
        assertNull(oracle.findCounterExample(model, AB));
        assertEquals(StateEquivalenceOracle.Status.CLOSED, oracle.last().status());
        assertEquals(129, oracle.last().readouts());
    }

    @Test
    void aMissingDeclaredFieldCannotCloseTheModel() {
        ObservedSimulator sim = new ObservedSimulator(sut(), false);
        StateEquivalenceOracle oracle = new StateEquivalenceOracle(sim, sim, List.of("s", "missing"), 4096);
        assertNull(oracle.findCounterExample(sut(), AB));
        assertEquals(StateEquivalenceOracle.Status.UNOBSERVABLE, oracle.last().status());
    }

    /** Four states: q0 -a-> q1 -a-> q2 -a-> q3 (self-loops on b); the first b/1 answer is only in q3. */
    static CompactMealy<String, String> sut() {
        CompactMealy<String, String> m = new CompactMealy<>(AB);
        int q0 = m.addInitialState(), q1 = m.addState(), q2 = m.addState(), q3 = m.addState();
        m.addTransition(q0, "a", q1, "0"); m.addTransition(q0, "b", q0, "0");
        m.addTransition(q1, "a", q2, "0"); m.addTransition(q1, "b", q1, "0");
        m.addTransition(q2, "a", q3, "0"); m.addTransition(q2, "b", q2, "0");
        m.addTransition(q3, "a", q3, "0"); m.addTransition(q3, "b", q3, "1");
        return m;
    }

    /** A hypothesis that merged q1 and q2 (needs a·a·a·b to be told apart: depth beyond a small bound). */
    static CompactMealy<String, String> merged() {
        CompactMealy<String, String> m = new CompactMealy<>(AB);
        int q0 = m.addInitialState(), q1 = m.addState(), q3 = m.addState();
        m.addTransition(q0, "a", q1, "0"); m.addTransition(q0, "b", q0, "0");
        m.addTransition(q1, "a", q1, "0"); m.addTransition(q1, "b", q1, "0");
        m.addTransition(q3, "a", q3, "0"); m.addTransition(q3, "b", q3, "1");
        return m;
    }

    @Test
    void closureAcceptsTheTrueModelAndRejectsAMergedOne() {
        ObservedSimulator sim = new ObservedSimulator(sut(), false);
        StateEquivalenceOracle o = new StateEquivalenceOracle(sim, sim);

        assertNull(o.findCounterExample(sut(), AB));
        assertTrue(o.last().closed(), o.last().toString());
        assertEquals(4, o.last().states());
        assertEquals(4, o.last().readouts());
        assertEquals(List.of("s"), o.last().fields());

        // The merged hypothesis answers every length-1 continuation like the SUT; the readout after a·a is q2's,
        // not q1's, and the hypothesis has no separating word for a state it does not have — so the closure
        // fails (UNRESOLVED) rather than pretend: the bounded tester takes over.
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(merged(), AB);
        assertFalse(o.last().closed());
        assertTrue(o.last().status() == StateEquivalenceOracle.Status.UNRESOLVED
                || o.last().status() == StateEquivalenceOracle.Status.COUNTEREXAMPLE, o.last().toString());
        if (ce != null) {
            assertFalse(merged().computeOutput(ce.getInput()).equals(ce.getOutput()));
        }
    }

    @Test
    void closureRefusesAReadoutThatIsNotAStateFunction() {
        ObservedSimulator blind = new ObservedSimulator(sut(), true);
        StateEquivalenceOracle o = new StateEquivalenceOracle(blind, blind);
        assertNull(o.findCounterExample(sut(), AB));
        assertEquals(StateEquivalenceOracle.Status.COLLISION, o.last().status());
        assertFalse(o.closed(sut()));
    }

    @Test
    void closureUsesTheReadoutToFindACounterexample() {
        // Hypothesis with the right states but a wrong edge: q0 -b-> q3 (the SUT stays in q0, same output 0).
        // The readout after b names q0, not q3; the hypothesis' separating word between q3 and q0 (b: 1 vs 0)
        // appended to it exposes the SUT, a counterexample the bounded tester would need depth 2 for.
        CompactMealy<String, String> h = sut();
        h.setTransition(0, "b", 3, "0");
        ObservedSimulator sim = new ObservedSimulator(sut(), false);
        StateEquivalenceOracle o = new StateEquivalenceOracle(sim, sim);
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(h, AB);
        assertNotNull(ce);
        assertEquals(StateEquivalenceOracle.Status.COUNTEREXAMPLE, o.last().status());
        assertEquals(Word.fromSymbols("b", "b"), ce.getInput());
        assertFalse(h.computeOutput(ce.getInput()).equals(ce.getOutput()));
        assertTrue(o.last().detail().contains("separating word"), o.last().detail());
    }

    static RunConfig config(boolean sound) {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.batches = List.of("core");
        c.properties = Repo.root().resolve("catalogue/properties");
        c.eqOracle = "wmethod";
        c.maxStates = 6;
        c.soundBbc = sound;
        return c;
    }

    @Test
    void theReferenceHarnessIsClosedUnderItsReadoutButNotClaimedSound() throws Exception {
        LearnRun.Result r = LearnRun.run(Repo.root().resolve("adapters/template"), config(true), tmp.resolve("sound"), "m");
        assertEquals(3, r.model().size());
        @SuppressWarnings("unchecked")
        Map<String, Object> bbc = (Map<String, Object>) r.stats().get("bbc");
        // closure is a diagnostic: equal readouts are consistent with the model, not proven sufficient
        assertEquals(Boolean.FALSE, bbc.get("sound"), bbc.toString());
        assertEquals("UNPROVEN", bbc.get("readout_sufficiency"), bbc.toString());
        @SuppressWarnings("unchecked")
        Map<String, Object> closure = (Map<String, Object>) bbc.get("closure");
        assertEquals("CLOSED", closure.get("status"));
        assertEquals(List.of("sa_state"), closure.get("readout_fields"));
        assertEquals("per_hypothesis", r.stats().get("schedule"));
        if (autosdls.core.ltsmin.LtsminCheck.installed()) {
            // the readout LTL step must really have run on every hypothesis, not been skipped for a late path setup
            @SuppressWarnings("unchecked")
            Map<String, Object> readoutLtl = (Map<String, Object>) bbc.get("readout_ltl");
            assertNotNull(readoutLtl, bbc.toString());
            assertTrue(((Number) readoutLtl.get("hypotheses_checked")).intValue() >= 1, readoutLtl.toString());
            assertTrue(((Number) readoutLtl.get("clauses_checked")).intValue() >= 1, readoutLtl.toString());
            assertTrue(((Map<?, ?>) readoutLtl.get("violated")).isEmpty(), readoutLtl.toString());
            assertNotNull(r.stats().get("ltsmin"), "final-model cross-check: " + r.stats().keySet());
        }
        assertEquals(autosdls.core.property.Verdict.HOLDS, r.report().verdict("SA-HAPPY"));
        @SuppressWarnings("unchecked")
        Map<String, Object> outcome = (Map<String, Object>) r.stats().get("run_outcome");
        assertEquals("CONFORMANCE_COMPLETED", outcome.get("termination"));
        assertEquals(true, outcome.get("final_conformance_completed"));
        String report = Files.readString(tmp.resolve("sound").resolve("m_report.md"));
        assertTrue(report.contains("Readout closure: **CLOSED**"), report);
        assertTrue(report.contains("UNPROVEN"), report);
        assertFalse(report.contains("is **closed**"), report);
        assertFalse(report.contains("correct for every implementation"), report);
        // HOLDS is qualified by what completed: the bounded tester, never the closure
        assertTrue(report.contains("| `SA-HAPPY` | COMP | holds (no counterexample up to 6 states) |"), report);

        // The default stays the bounded tester, with the same qualifier.
        LearnRun.Result b = LearnRun.run(Repo.root().resolve("adapters/template"), config(false), tmp.resolve("bounded"), "m");
        String bounded = Files.readString(tmp.resolve("bounded").resolve("m_report.md"));
        assertTrue(bounded.contains("| `SA-HAPPY` | COMP | holds (no counterexample up to 6 states) |"), bounded);
        assertFalse(bounded.contains("Readout closure"), bounded);
        assertNull(((Map<?, ?>) b.stats().get("config")).get("sound_bbc") == Boolean.TRUE ? "x" : null);
        assertNull(ModelIO.separatingWord(r.model(), b.model(), r.alphabet()));
    }

    /** A target whose behaviour depends on a counter its readout does not expose: OK to {@code a} three times, then ERROR. */
    static final class HiddenCounterSul implements ReadoutSUL {
        int count;
        @Override public void pre() { count = 0; }
        @Override public void post() {}
        @Override public String step(String in) {
            if (in.equals("b")) return "0";
            return ++count > 3 ? "ERROR" : "OK";
        }
        @Override public Map<String, String> readout() { return Map.of("s", "Idle"); }
    }

    @Test
    void aHiddenCounterClosesTheReadoutWithoutProvingTheModel() throws Exception {
        // The one-state hypothesis a/OK, b/0 is wrong (a·a·a·a answers ERROR) yet every one-step probe from the
        // single readout agrees with it: the closure is CLOSED. That is exactly why closure must never be
        // reported as soundness — it is relative to a readout whose sufficiency is unproven.
        CompactMealy<String, String> h = new CompactMealy<>(AB);
        h.addInitialState();
        h.addTransition(0, "a", 0, "OK");
        h.addTransition(0, "b", 0, "0");
        HiddenCounterSul sul = new HiddenCounterSul();
        StateEquivalenceOracle o = new StateEquivalenceOracle(sul, sul);
        assertNull(o.findCounterExample(h, AB));
        assertEquals(StateEquivalenceOracle.Status.CLOSED, o.last().status());
        assertEquals(1, o.last().readouts());
        sul.pre();
        String fourth = null;
        for (int i = 0; i < 4; i++) fourth = sul.step("a");
        sul.post();
        assertEquals("ERROR", fourth, "the hypothesis is wrong, the closure could not see it");

        // End to end: the closure is recorded as CLOSED, soundness is not claimed and HOLDS stays bounded.
        LearnAlphabet ab = new LearnAlphabet(List.of("a", "b"), List.of("OK", "0", "ERROR"), List.of(), Map.of(), Map.of());
        RunConfig c = config(true);
        c.maxStates = 2;
        LearnRun.Result r = LearnRun.learn(sul, null, ab, Map.of(), Map.of(), List.of(), List.of(), c, tmp.resolve("hidden"), "h", Map.of());
        @SuppressWarnings("unchecked")
        Map<String, Object> bbc = (Map<String, Object>) r.stats().get("bbc");
        @SuppressWarnings("unchecked")
        Map<String, Object> closure = (Map<String, Object>) bbc.get("closure");
        assertEquals("CLOSED", closure.get("status"), closure.toString());
        assertEquals(Boolean.FALSE, bbc.get("sound"));
        assertEquals("UNPROVEN", bbc.get("readout_sufficiency"));
        String report = Files.readString(tmp.resolve("hidden").resolve("h_report.md"));
        assertTrue(report.contains("UNPROVEN"), report);
        assertFalse(report.contains("is **closed**"), report);
        assertFalse(report.contains("correct for every implementation"), report);
    }

    @Test
    void soundBbcNeedsAReadout() throws Exception {
        LearnAlphabet core = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.yaml")).select(List.of("core"));
        RunConfig c = config(true);
        try {
            LearnRun.learn(new MealySimulatorSUL<>(sut()), null, core, Map.of(), c, tmp.resolve("x"), "x", Map.of());
            throw new AssertionError("expected a refusal");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("readout"), e.getMessage());
        }
    }
}
