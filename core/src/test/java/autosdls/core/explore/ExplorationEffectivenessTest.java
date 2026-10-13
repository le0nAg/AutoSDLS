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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.core.config.RunConfig;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;

/**
 * notes/improvements.md 1.a: one fixture per step. Each shows the blind spot with the step's
 * toggle off and its removal with the toggle on.
 */
class ExplorationEffectivenessTest {

    private static final PrintStream QUIET = new PrintStream(OutputStream.nullOutputStream());

    private static ExplorationOracle oracle(RunConfig.Exploration x, SUL<String, String> sul) {
        return new ExplorationOracle(x, 0, sul, new InMemoryEvidenceSink(), () -> 1, QUIET);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> lastRound(ExplorationOracle o) {
        return ((List<Map<String, Object>>) o.stats().get("rounds")).getLast();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> lane(ExplorationOracle o, String strategy) {
        return ((Map<String, Map<String, Object>>) lastRound(o).get("strategies")).get(strategy);
    }

    /** {@code a} followed by {@code n} distractors {@code d01..}: a large alphabet that fills the caps. */
    private static List<String> withDistractors(List<String> core, int n) {
        List<String> out = new ArrayList<>(core);
        for (int i = 1; i <= n; i++) out.add(String.format("d%02d", i));
        return out;
    }

    // ---- step 1: after `a`, any two further operations expose ERR; 23 inputs fill a cap of 24 with single inputs
    private static final List<String> A23 = withDistractors(List.of("a"), 22);

    private static CompactMealy<String, String> prepareThenProbe() {
        List<Object[]> ts = new ArrayList<>();
        ts.add(t(0, "a", 1, "OK"));
        for (String i : A23) {
            ts.add(t(1, i, 2, "OK"));
            ts.add(t(2, i, 2, "ERR"));
        }
        return mealy(A23, 3, ts.toArray(Object[][]::new));
    }

    @Test
    void balancedContinuationsKeepTwoStepSuffixesUnderTheCap() {
        RunConfig.Exploration off = settings(BoundedSequences.ID);
        off.boundedMaxDepth = 1;
        off.continuationsBalanced = false;
        ExplorationOracle legacy = oracle(off, sul(prepareThenProbe()));
        assertNull(legacy.findCounterExample(allOk(A23), A23));
        Map<?, ?> cats = (Map<?, ?>) lastRound(legacy).get("continuations");
        assertEquals(0L, ((Map<?, ?>) cats.get("generic")).get("selected"));
        assertEquals(529L, ((Map<?, ?>) lastRound(legacy).get("truncated")).get("continuations.generic"));

        RunConfig.Exploration on = settings(BoundedSequences.ID);
        on.boundedMaxDepth = 1;
        ExplorationOracle balanced = oracle(on, sul(prepareThenProbe()));
        DefaultQuery<String, Word<String>> ce = balanced.findCounterExample(allOk(A23), A23);
        assertNotNull(ce);
        assertEquals("a", ce.getInput().firstSymbol());
        assertEquals(3, ce.getInput().size());
        Map<?, ?> selected = (Map<?, ?>) lastRound(balanced).get("continuations");
        assertTrue(((Number) ((Map<?, ?>) selected.get("generic")).get("selected")).longValue() >= 10, selected.toString());
    }

    @Test
    void cappedContinuationsRotateReproduciblyAcrossHypotheses() {
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        CompactMealy<String, String> h = allOk(A23);
        List<List<String>> h1 = HypothesisContext.of(1, 7, h, A23, x, List.of(), List.of(), null).continuations();
        List<List<String>> h1again = HypothesisContext.of(1, 7, h, A23, x, List.of(), List.of(), null).continuations();
        List<List<String>> h2 = HypothesisContext.of(2, 7, h, A23, x, List.of(), List.of(), null).continuations();
        assertEquals(h1, h1again);
        assertFalse(h1.equals(h2), "a new hypothesis should see a different sample of the capped categories");
        assertEquals(24, h1.size());
        assertEquals(List.of(), h1.getFirst());
        for (int k = 1; k < h1.size(); k++) assertTrue(h1.get(k - 1).size() <= h1.get(k).size(), "ordered by length");
    }

    // ---- step 2: the counter of ExplorationOracleTest, advanced only by a then b, plus eight self-loop distractors
    private static final List<String> ABP8 = withDistractors(List.of("a", "b", "p"), 8);

    private static CompactMealy<String, String> cycleCounter() {
        List<Object[]> ts = new ArrayList<>();
        for (int k = 0; k <= 3; k++) {
            int idle = 2 * k;
            int armed = 2 * k + 1;
            ts.add(t(idle, "a", armed, "OK"));
            ts.add(t(armed, "b", 2 * Math.min(k + 1, 3), "OK"));
            ts.add(t(armed, "p", idle, k == 3 ? "ERR" : "OK"));
            ts.add(t(idle, "p", idle, k == 3 ? "ERR" : "OK"));
        }
        return mealy(ABP8, 8, ts.toArray(Object[][]::new));
    }

    @Test
    void balancedCyclesGiveEveryLengthASlot() {
        RunConfig.Exploration x = settings(Cycles.ID);
        HypothesisContext ctx = HypothesisContext.of(1, 0, allOk(ABP8), ABP8, x, List.of(), List.of(), null);
        List<List<String>> cycles = Cycles.cyclesOf(ctx, 0);
        assertEquals(8, cycles.size());
        Set<Integer> lengths = new HashSet<>();
        Set<String> firsts = new HashSet<>();
        cycles.forEach(w -> {
            lengths.add(w.size());
            firsts.add(w.getFirst());
        });
        assertEquals(Set.of(1, 2, 3), lengths);
        assertTrue(firsts.size() >= 3, "first operations diversified: " + cycles);

        x.cyclesBalanced = false;
        HypothesisContext legacy = HypothesisContext.of(1, 0, allOk(ABP8), ABP8, x, List.of(), List.of(), null);
        assertTrue(Cycles.cyclesOf(legacy, 0).stream().allMatch(w -> w.size() == 1), "shortlex: self-loops take every slot");
        assertTrue(legacy.truncatedLowerBound().contains("cycles"));
    }

    @Test
    void twoOperationCycleIsReachedDespiteManySelfLoops() {
        RunConfig.Exploration off = settings(Cycles.ID);
        off.cyclesBalanced = false;
        off.checkpointNeighbors = false;
        off.sampledCheckpoints = 0;
        off.maxGenericDepth = 1;
        assertNull(oracle(off, sul(cycleCounter())).findCounterExample(allOk(ABP8), ABP8));

        RunConfig.Exploration on = settings(Cycles.ID);
        on.checkpointNeighbors = false;
        on.sampledCheckpoints = 0;
        on.maxGenericDepth = 1;
        DefaultQuery<String, Word<String>> ce = oracle(on, sul(cycleCounter())).findCounterExample(allOk(ABP8), ABP8);
        assertNotNull(ce);
        assertEquals("ERR", ce.getOutput().lastSymbol());
    }

    // ---- step 3: lazy generation
    @Test
    void cycleSearchDoesNotEnumerateEveryWordOfALargeAlphabet() {
        List<String> big = withDistractors(List.of(), 40);
        RunConfig.Exploration x = settings(Cycles.ID);
        x.cycleMaxPerState = 3;
        HypothesisContext ctx = HypothesisContext.of(1, 0, allOk(big), big, x, List.of(), List.of(), null);
        long before = ctx.generationSteps();
        assertEquals(3, Cycles.cyclesOf(ctx, 0).size());
        long steps = ctx.generationSteps() - before;
        assertTrue(steps < 2_000, "cycle search took " + steps + " steps; 40^3 = 64000 words exist");
        assertTrue(Words.count(40, 3) == 64_000);
    }

    @Test
    void generationBudgetCutoffIsNotAnExhaustedSuite() {
        List<String> big = withDistractors(List.of(), 40);
        RunConfig.Exploration x = settings(BoundedSequences.ID);
        x.maxGenerationSteps = 500;
        ExplorationOracle o = oracle(x, sul(allOk(big)));
        assertNull(o.findCounterExample(allOk(big), big));
        assertEquals("GENERATION_CUTOFF", lane(o, BoundedSequences.ID).get("status"));
        assertFalse(o.finalRoundCompleted());
        assertTrue(((List<?>) lastRound(o).get("generation_cutoff")).contains(BoundedSequences.ID));
    }

    @Test
    void lazyWordsMatchShortlexOrder() {
        List<String> ab = List.of("a", "b");
        List<List<String>> all = new ArrayList<>();
        Words.all(ab, 0, 2).forEachRemaining(all::add);
        assertEquals(List.of(List.of(), List.of("a"), List.of("b"), List.of("a", "a"), List.of("a", "b"),
                List.of("b", "a"), List.of("b", "b")), all);
        assertEquals(List.of("b", "a"), Words.at(ab, 2, 2));
    }

    // ---- step 4: an 11-symbol probe that does not fit, then a 5-symbol one that does
    private static final class Listed implements ExplorationStrategy {
        private final List<List<String>> words;

        Listed(List<List<String>> words) {
            this.words = words;
        }

        @Override public String id() { return "listed"; }

        @Override
        public Iterator<Probe> probes(HypothesisContext ctx) {
            return words.stream().map(w -> new Probe(Word.fromList(w), new ProbeOrigin("listed", ctx.id(), List.of(), w, null, List.of())))
                    .iterator();
        }
    }

    @Test
    void probeThatDoesNotFitIsParkedAndACheaperOneRuns() {
        List<String> tp = List.of("t", "p");
        CompactMealy<String, String> actual = mealy(tp, 1, t(0, "p", 0, "ERR"));
        List<List<String>> words = List.of(Collections.nCopies(11, "t"), List.of("t", "t", "t", "t", "p"));
        RunConfig.Exploration x = settings(Cycles.ID);
        x.perHypothesisSymbols = 30;
        x.totalSymbols = 30;
        x.freshReplays = 2;

        x.lookahead = 0;
        ExplorationOracle strict = new ExplorationOracle(x, List.of(new Listed(words)), sul(actual), new InMemoryEvidenceSink(), () -> 1, QUIET);
        assertNull(strict.findCounterExample(allOk(tp), tp));
        assertEquals("BUDGET_EXHAUSTED", lane(strict, "listed").get("status"));

        x.lookahead = 32;
        ExplorationOracle o = new ExplorationOracle(x, List.of(new Listed(words)), sul(actual), new InMemoryEvidenceSink(), () -> 1, QUIET);
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(allOk(tp), tp);
        assertNotNull(ce);
        assertEquals(Word.fromList(words.get(1)), ce.getInput());
        assertTrue(o.symbols() <= 30, "spent " + o.symbols());
        assertEquals(1, lane(o, "listed").get("deferred_unrun"));
    }

    @Test
    void parkedProbesThatNeverFitAreReportedAsBudgetNotSuite() {
        List<String> tp = List.of("t", "p");
        List<List<String>> words = List.of(Collections.nCopies(11, "t"), List.of("t"));
        RunConfig.Exploration x = settings(Cycles.ID);
        x.perHypothesisSymbols = 30;
        x.totalSymbols = 30;
        ExplorationOracle o = new ExplorationOracle(x, List.of(new Listed(words)), sul(allOk(tp)), new InMemoryEvidenceSink(), () -> 1, QUIET);
        assertNull(o.findCounterExample(allOk(tp), tp));
        assertEquals("BUDGET_EXHAUSTED", lane(o, "listed").get("status"));
        assertFalse(o.finalRoundCompleted());
    }

    // ---- step 5: p fails only after exactly seven t's
    private static final List<String> TP = List.of("t", "p");

    private static CompactMealy<String, String> seventh() {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i < 8; i++) ts.add(t(i, "t", i + 1, "OK"));
        ts.add(t(7, "p", 7, "ERR"));
        return mealy(TP, 9, ts.toArray(Object[][]::new));
    }

    @Test
    void neighbouringCheckpointCatchesAnEffectBetweenGeometricCounts() {
        RunConfig.Exploration off = settings(Cycles.ID);
        off.repetitionCheckpoints = new ArrayList<>(List.of(1, 2, 4, 8));
        off.checkpointNeighbors = false;
        off.sampledCheckpoints = 0;
        off.cycleMaxLength = 1; // (t·p)^8 would read every count up to 8
        assertNull(oracle(off, sul(seventh())).findCounterExample(allOk(TP), TP));

        RunConfig.Exploration on = settings(Cycles.ID);
        on.repetitionCheckpoints = new ArrayList<>(List.of(1, 2, 4, 8));
        on.sampledCheckpoints = 0;
        on.cycleMaxLength = 1;
        ExplorationOracle o = oracle(on, sul(seventh()));
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(allOk(TP), TP);
        assertNotNull(ce);
        assertEquals("ERR", ce.getOutput().lastSymbol());
        assertEquals(7, ce.getInput().asList().stream().filter("t"::equals).count());
        assertEquals(List.of(1, 2, 4, 8, 3, 5, 7, 9), lastRound(o).get("checkpoints"));
    }

    @Test
    void sampledCheckpointsAreReproducibleAndWithinRange() {
        RunConfig.Exploration x = settings(Cycles.ID);
        x.checkpointNeighbors = false;
        x.sampledCheckpoints = 3;
        HypothesisContext a = HypothesisContext.of(4, 11, allOk(TP), TP, x, List.of(), List.of(), null);
        HypothesisContext b = HypothesisContext.of(4, 11, allOk(TP), TP, x, List.of(), List.of(), null);
        List<Integer> ks = Cycles.checkpoints(a);
        assertEquals(ks, Cycles.checkpoints(b));
        assertEquals(x.repetitionCheckpoints, ks.subList(0, x.repetitionCheckpoints.size()));
        assertEquals(x.repetitionCheckpoints.size() + 3, ks.size());
        assertTrue(ks.stream().allMatch(k -> k >= 1 && k <= 16));
    }

    // ---- step 6: b then c fails; the hypothesis has one state, so b is just another history of it
    private static final List<String> ABC = List.of("a", "b", "c");

    @Test
    void traceFrontierExtendsExecutedHistories() {
        CompactMealy<String, String> actual = mealy(ABC, 2, t(0, "b", 1, "OK"), t(1, "c", 1, "ERR"));

        RunConfig.Exploration alt = settings(AlternativeHistories.ID);
        alt.maxHistoriesPerState = 1;
        assertNull(oracle(alt, sul(actual)).findCounterExample(allOk(ABC), ABC));

        RunConfig.Exploration x = settings(TraceFrontier.ID);
        ExplorationOracle o = oracle(x, sul(actual));
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(allOk(ABC), ABC);
        assertNotNull(ce);
        assertEquals("ERR", ce.getOutput().lastSymbol());
        assertEquals("c", ce.getInput().lastSymbol());
        assertTrue(ce.getInput().asList().contains("b"));
        assertTrue(((Number) ((Map<?, ?>) o.stats().get("trace_tree")).get("nodes")).intValue() > 1);
    }

    @Test
    void traceTreeIsBoundedAndStopsAtTheFirstSinkOutput() {
        TraceTree tree = new TraceTree(3);
        tree.add(new ProbeObservation("e1", "exploration", null, null, 1, List.of("a", "b", "c"), List.of("a", "b", "c"),
                List.of("OK", "OK", "OK"), List.of("OK", "REFUSED", "REFUSED"), -1, ProbeObservation.Completion.MATCHED,
                null, 1, 3, 1, 0));
        assertEquals(3, tree.size()); // root, a, a·b — the virtual answer to c is left out
        tree.add(new ProbeObservation("e2", "exploration", null, null, 1, List.of("c"), List.of("c"),
                List.of("OK"), List.of("OK"), -1, ProbeObservation.Completion.MATCHED, null, -1, 1, 1, 0));
        assertEquals(3, tree.size());
        assertEquals(1L, tree.toJson().get("dropped_steps"));
    }

    // ---- step 7: from the state after x, a then b fails; each of a and b alone looks fine
    private static final List<String> XAB = List.of("x", "a", "b");

    @Test
    void transitionPairsExerciseAnInteractionOfTwoTestedTransitions() {
        CompactMealy<String, String> actual = mealy(XAB, 3, t(0, "x", 1, "OK"), t(1, "a", 2, "OK"), t(2, "b", 2, "ERR"));
        CompactMealy<String, String> hyp = mealy(XAB, 2, t(0, "x", 1, "OK"));

        RunConfig.Exploration bounded = settings(BoundedSequences.ID);
        bounded.boundedMaxDepth = 0;
        bounded.maxGenericDepth = 1;
        bounded.characterizingSet = false;
        assertNull(oracle(bounded, sul(actual)).findCounterExample(hyp, XAB));

        RunConfig.Exploration x = settings(TransitionPairs.ID);
        x.pairContinuations = 1;
        x.pairUnguidedShare = 0;
        ExplorationOracle o = oracle(x, sul(actual));
        DefaultQuery<String, Word<String>> ce = o.findCounterExample(hyp, XAB);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("x", "a", "b"), ce.getInput());
        Map<?, ?> cov = (Map<?, ?>) lastRound(o).get("coverage");
        assertTrue(((Number) cov.get("covered_pairs")).intValue() > 0);
        assertEquals(18L, cov.get("hypothesis_pairs"));
    }

    @Test
    void transitionPairsSuiteIsFiniteAndSkipsCoveredPairs() {
        RunConfig.Exploration x = settings(TransitionPairs.ID);
        x.pairContinuations = 1;
        ExplorationOracle o = oracle(x, sul(allOk(XAB)));
        assertNull(o.findCounterExample(allOk(XAB), XAB));
        assertEquals("FINITE_SUITE_EXHAUSTED", lane(o, TransitionPairs.ID).get("status"));
        Map<?, ?> cov = (Map<?, ?>) lastRound(o).get("coverage");
        assertEquals(9, cov.get("covered_pairs"));
        assertTrue(((Number) lane(o, TransitionPairs.ID).get("probes")).intValue() <= 9 + 9);
    }
}
