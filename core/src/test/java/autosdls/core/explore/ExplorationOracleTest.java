package autosdls.core.explore;

import static autosdls.core.explore.Fixtures.allOk;
import static autosdls.core.explore.Fixtures.mealy;
import static autosdls.core.explore.Fixtures.settings;
import static autosdls.core.explore.Fixtures.sul;
import static autosdls.core.explore.Fixtures.t;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import autosdls.core.config.RunConfig;
import autosdls.core.learn.RepetitionEQOracle;
import de.learnlib.oracle.membership.SULOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;

class ExplorationOracleTest {

    private static final PrintStream QUIET = new PrintStream(OutputStream.nullOutputStream());

    private static ExplorationOracle oracle(RunConfig.Exploration x, SUL<String, String> sul, EvidenceSink sink) {
        return new ExplorationOracle(x, sul, sink, () -> 1, QUIET);
    }

    @SuppressWarnings("unchecked")
    private static String status(ExplorationOracle o, String strategy) {
        List<Map<String, Object>> rounds = (List<Map<String, Object>>) o.stats().get("rounds");
        Map<String, Map<String, Object>> st = (Map<String, Map<String, Object>>) rounds.getLast().get("strategies");
        return (String) st.get(strategy).get("status");
    }

    // ---- fixture: hidden effect visible only through a two-step suffix
    private static final List<String> ABC = List.of("a", "b", "c");

    private static CompactMealy<String, String> twoStep() {
        return mealy(ABC, 3, t(0, "a", 1, "OK"), t(1, "b", 2, "OK"), t(2, "c", 2, "ERR"));
    }

    @Test
    void multiStepContinuationFindsWhatOneStepMisses() {
        RunConfig.Exploration one = settings(BoundedSequences.ID);
        one.boundedMaxDepth = 1;
        one.maxGenericDepth = 1;
        ExplorationOracle shallow = oracle(one, sul(twoStep()), new InMemoryEvidenceSink());
        assertNull(shallow.findCounterExample(allOk(ABC), ABC));
        assertEquals("FINITE_SUITE_EXHAUSTED", status(shallow, BoundedSequences.ID));
        assertTrue(shallow.finalRoundCompleted());

        RunConfig.Exploration two = settings(BoundedSequences.ID);
        two.boundedMaxDepth = 1;
        two.maxGenericDepth = 2;
        ExplorationOracle deep = oracle(two, sul(twoStep()), new InMemoryEvidenceSink());
        DefaultQuery<String, Word<String>> ce = deep.findCounterExample(allOk(ABC), ABC);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("a", "b", "c"), ce.getInput());
        assertEquals("ERR", ce.getOutput().lastSymbol());
        assertEquals("COUNTEREXAMPLE_FOUND", status(deep, BoundedSequences.ID));
    }

    // ---- fixture: hidden counter advanced only by the two-operation cycle a·b, read by p
    private static final List<String> ABP = List.of("a", "b", "p");

    private static CompactMealy<String, String> cycleCounter() {
        // states 2k: counter k, idle; 2k+1: counter k, after a. b after a advances; p at counter 3 fails.
        List<Object[]> ts = new ArrayList<>();
        for (int k = 0; k <= 3; k++) {
            int idle = 2 * k;
            int armed = 2 * k + 1;
            int nextIdle = 2 * Math.min(k + 1, 3);
            ts.add(t(idle, "a", armed, "OK"));
            ts.add(t(armed, "b", nextIdle, "OK"));
            ts.add(t(armed, "a", armed, "OK"));
            ts.add(t(armed, "p", idle, k == 3 ? "ERR" : "OK"));
            ts.add(t(idle, "p", idle, k == 3 ? "ERR" : "OK"));
        }
        return mealy(ABP, 8, ts.toArray(Object[][]::new));
    }

    @Test
    void shortCycleExposesACounterThatSelfLoopsAndShortSequencesMiss() {
        RunConfig.Exploration bounded = settings(BoundedSequences.ID);
        assertNull(oracle(bounded, sul(cycleCounter()), new InMemoryEvidenceSink()).findCounterExample(allOk(ABP), ABP));

        RunConfig.Exploration cycles = settings(Cycles.ID);
        ExplorationOracle o = oracle(cycles, sul(cycleCounter()), new InMemoryEvidenceSink());
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(allOk(ABP), ABP);
        assertNotNull(ce);
        assertEquals("ERR", ce.getOutput().lastSymbol());
        assertEquals(Word.fromSymbols("a", "b", "a", "b", "a", "b", "p"), ce.getInput()
                .subWord(ce.getInput().size() - 7));
    }

    // ---- fixture: temporary effect — p fails after exactly two t's, then recovers
    private static final List<String> TP = List.of("t", "p");

    private static CompactMealy<String, String> temporary() {
        return mealy(TP, 4, t(0, "t", 1, "OK"), t(1, "t", 2, "OK"), t(2, "t", 3, "OK"), t(2, "p", 2, "ERR"));
    }

    @Test
    void intermediateCheckpointCatchesATemporaryEffectTheFinalCountMisses() {
        var legacy = new RepetitionEQOracle(sul(temporary()), new SULOracle<>(sul(temporary())), 8);
        assertNull(legacy.findCounterExample(allOk(TP), TP));

        RunConfig.Exploration cycles = settings(Cycles.ID);
        cycles.repetitionCheckpoints = new ArrayList<>(List.of(1, 2, 4, 8));
        DefaultQuery<String, Word<String>> ce = oracle(cycles, sul(temporary()), new InMemoryEvidenceSink())
                .findCounterExample(allOk(TP), TP);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("t", "t", "p"), ce.getInput());
    }

    // ---- fixture: two histories (a, b) the hypothesis merges; only b·c fails
    @Test
    void alternativeHistoryDistinguishesMergedStates() {
        CompactMealy<String, String> actual = mealy(ABC, 3, t(0, "a", 1, "OK"), t(0, "b", 2, "OK"), t(2, "c", 2, "ERR"));
        CompactMealy<String, String> merged = mealy(ABC, 2, t(0, "a", 1, "OK"), t(0, "b", 1, "OK"));

        RunConfig.Exploration bounded = settings(BoundedSequences.ID);
        bounded.boundedMaxDepth = 0;
        bounded.maxGenericDepth = 1;
        bounded.characterizingSet = false;
        assertNull(oracle(bounded, sul(actual), new InMemoryEvidenceSink()).findCounterExample(merged, ABC));

        RunConfig.Exploration alt = settings(AlternativeHistories.ID);
        alt.maxGenericDepth = 1;
        alt.characterizingSet = false;
        DefaultQuery<String, Word<String>> ce = oracle(alt, sul(actual), new InMemoryEvidenceSink()).findCounterExample(merged, ABC);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("b", "c"), ce.getInput());
    }

    @Test
    void oneStateHypothesisStillGetsGenericProbes() {
        List<String> a = List.of("a");
        CompactMealy<String, String> actual = mealy(a, 2, t(0, "a", 1, "OK"), t(1, "a", 1, "ERR"));
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        x.boundedMaxDepth = 0;
        x.characterizingSet = true; // empty on one state: generic words must carry the search
        DefaultQuery<String, Word<String>> ce = oracle(x, sul(actual), new InMemoryEvidenceSink()).findCounterExample(allOk(a), a);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("a", "a"), ce.getInput());
    }

    @Test
    void accessMismatchIsConfirmedAndReturnedInsteadOfAborting() {
        List<String> ab = List.of("a", "b");
        CompactMealy<String, String> hyp = mealy(ab, 2, t(0, "a", 1, "OK"));
        CompactMealy<String, String> actual = mealy(ab, 2, t(0, "a", 1, "X"));

        // the repetition oracle returns a stable access mismatch too (2026-10-20: it used to abort the run)
        var repetition = new RepetitionEQOracle(sul(actual), new SULOracle<>(sul(actual)), 2);
        DefaultQuery<String, Word<String>> rce = repetition.findCounterExample(hyp, ab);
        assertNotNull(rce);
        assertEquals(Word.fromSymbols("a"), rce.getInput());
        assertEquals(Word.fromSymbols("X"), rce.getOutput());

        InMemoryEvidenceSink sink = new InMemoryEvidenceSink();
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        x.boundedMaxDepth = 0;
        DefaultQuery<String, Word<String>> ce = oracle(x, sul(actual), sink).findCounterExample(hyp, ab);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("a"), ce.getInput());
        assertEquals(Word.fromSymbols("X"), ce.getOutput());
        Map<String, Object> record = sink.counterexamples().getFirst();
        assertEquals("REPRODUCED", record.get("outcome"));
        assertEquals(2, ((List<?>) record.get("confirmations")).size());
        // every confirmation is a linked execution of its own
        String initial = (String) record.get("initial_execution");
        assertEquals(2, sink.executions().stream().filter(e -> initial.equals(e.replayOf())).count());
    }

    /** {@code p} answers ERR on the second reset only: its replay cannot agree with the probe. */
    static final class FlakySUL implements SUL<String, String> {
        int resets;

        @Override public void pre() { resets++; }
        @Override public void post() {}
        @Override public String step(String in) { return in.equals("p") && resets == 2 ? "ERR" : "OK"; }
    }

    @Test
    void inconsistentReplayIsUnresolvedEvidenceNotAPass() {
        InMemoryEvidenceSink sink = new InMemoryEvidenceSink();
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        x.boundedMaxDepth = 0;
        x.maxGenericDepth = 1;
        ExplorationOracle o = oracle(x, new FlakySUL(), sink);
        assertNull(o.findCounterExample(allOk(TP), TP));
        assertFalse(o.unresolved().isEmpty());
        assertFalse(o.finalRoundCompleted());
        assertEquals("INCONSISTENT", sink.counterexamples().getFirst().get("outcome"));
        assertEquals(0, o.counterexamples());
    }

    /** {@code p} fails from the start; the third execution (the first replay of [p]) dies mid-query. */
    static final class DyingSUL implements SUL<String, String> {
        int resets;

        @Override public void pre() { resets++; }
        @Override public void post() {}
        @Override public String step(String in) {
            if (resets == 3) throw new IllegalStateException("link down");
            return in.equals("p") ? "ERR" : "OK";
        }
    }

    @Test
    void cutoffDuringConfirmationIsNotCompletedAndNotAPass() {
        InMemoryEvidenceSink sink = new InMemoryEvidenceSink();
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        x.maxGenericDepth = 1;
        x.characterizingSet = false;
        x.boundedMaxDepth = 1;
        ExplorationOracle o = oracle(x, new DyingSUL(), sink);
        // first p mismatch: its first replay dies -> NOT_COMPLETED; the next p probe reproduces cleanly
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(allOk(TP), TP);
        assertEquals("NOT_COMPLETED", sink.counterexamples().getFirst().get("outcome"));
        assertEquals(1, o.unresolved().size());
        assertTrue(sink.executions().stream().anyMatch(e -> e.completion() == ProbeObservation.Completion.INCOMPLETE));
        assertNotNull(ce); // a later, cleanly reproduced mismatch still refines
    }

    @Test
    void tinyBudgetIsRespectedAndReportedAsExhausted() {
        RunConfig.Exploration x = settings(BoundedSequences.ID, Cycles.ID);
        x.totalSymbols = 4;
        x.perHypothesisSymbols = 4;
        ExplorationOracle o = oracle(x, sul(temporary()), new InMemoryEvidenceSink());
        assertNull(o.findCounterExample(allOk(TP), TP));
        assertTrue(o.symbols() <= 4, "spent " + o.symbols());
        assertEquals("BUDGET_EXHAUSTED", status(o, Cycles.ID));
        assertFalse(o.finalRoundCompleted());
        assertEquals(Boolean.TRUE, o.stats().get("total_budget_exhausted"));
        // the total budget spans hypotheses: the next one gets nothing
        assertNull(o.findCounterExample(allOk(TP), TP));
        assertTrue(o.symbols() <= 4);
    }

    /** Endless matching probes: a strategy that would eat any budget it is given. */
    static final class Hog implements ExplorationStrategy {
        int produced;

        @Override public String id() { return "hog"; }

        @Override
        public Iterator<Probe> probes(HypothesisContext ctx) {
            return new Iterator<>() {
                @Override public boolean hasNext() { return true; }
                @Override public Probe next() {
                    produced++;
                    List<String> w = new ArrayList<>();
                    for (int k = produced; k > 0; k /= 2) w.add((k & 1) == 0 ? "t" : "x");
                    return new Probe(Word.fromList(w), new ProbeOrigin("hog", ctx.id(), List.of(), w, null, List.of()));
                }
            };
        }
    }

    @Test
    void roundRobinKeepsOneStrategyFromStarvingTheOthers() {
        List<String> tx = List.of("t", "x", "p");
        Hog hog = new Hog();
        RunConfig.Exploration x = settings(Cycles.ID);
        x.repetitionCheckpoints = new ArrayList<>(List.of(1, 2));
        ExplorationOracle o = new ExplorationOracle(x, List.of(hog, new Cycles()),
                sul(mealy(tx, 4, t(0, "t", 1, "OK"), t(1, "t", 2, "OK"), t(2, "t", 3, "OK"), t(2, "p", 2, "ERR"))),
                new InMemoryEvidenceSink(), () -> 1, QUIET);
        CompactMealy<String, String> hyp = allOk(tx);
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(hyp, tx);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("t", "t", "p"), ce.getInput().suffix(3));
        assertEquals("ERR", ce.getOutput().lastSymbol());
        assertEquals("PREEMPTED", status(o, "hog"));
        assertTrue(hog.produced < 200, "hog ran " + hog.produced + " probes");
    }

    @Test
    void probesOverMaxQueryLengthAreCountedNotRun() {
        RunConfig.Exploration x = settings(Cycles.ID);
        x.maxQueryLength = 2;
        ExplorationOracle o = oracle(x, sul(temporary()), new InMemoryEvidenceSink());
        assertNull(o.findCounterExample(allOk(TP), TP));
        @SuppressWarnings("unchecked")
        Map<String, Object> lane = ((Map<String, Map<String, Object>>) ((List<Map<String, Object>>) o.stats().get("rounds"))
                .getLast().get("strategies")).get(Cycles.ID);
        assertTrue(((Number) lane.get("over_max_query_length")).intValue() > 0);
    }
}
