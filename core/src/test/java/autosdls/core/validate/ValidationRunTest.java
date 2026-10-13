package autosdls.core.validate;

import static autosdls.core.validate.Models.distractors;
import static autosdls.core.validate.Models.mealy;
import static autosdls.core.validate.Models.t;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.core.config.RunConfig;
import autosdls.core.explore.EvidenceReader;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;

class ValidationRunTest {

    private static final PrintStream QUIET = new PrintStream(PrintStream.nullOutputStream());

    @TempDir
    Path tmp;

    private ValidationRun.Result validate(CompactMealy<String, String> reference, CompactMealy<String, String> candidate,
                                          RunConfig.Validation v) throws IOException {
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", candidate, Map.of());
        return ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(reference)), scope, v, 7, Map.of(),
                ValidationRun.Options.none(), tmp.resolve("out"), QUIET);
    }

    @Test
    void exactCandidateAgreesWithinScopeAndModelIsUntouched() throws IOException {
        List<String> in = distractors(List.of("t", "p"), 2);
        CompactMealy<String, String> ref = Models.seventh(in);
        Path dot = tmp.resolve("run/m.dot");
        ValidationRun.Result r = validate(ref, ref, Models.settings());
        assertEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, r.outcome(), String.valueOf(r.reasons()));
        assertEquals(0, r.exitCode());
        assertEquals("PASSED", r.json().get("preflight_status"));
        assertEquals(Boolean.TRUE, r.json().get("model_unchanged"));
        assertEquals(Models.hash(dot), ((Map<?, ?>) r.json().get("scope")).get("model_sha256"));
        for (String f : List.of("validation.json", "validation_manifest.json", "validation_report.md", "validation_executions.jsonl")) {
            assertTrue(Files.exists(tmp.resolve("out").resolve(f)), f);
        }
        // every execution reached the SUT and was streamed
        EvidenceReader.Records recs = EvidenceReader.read(tmp.resolve("out/validation_executions.jsonl"));
        assertFalse(recs.truncatedTail());
        Map<?, ?> costs = (Map<?, ?>) r.json().get("costs");
        assertEquals(((Number) costs.get("physical_symbols")).longValue(),
                recs.records().stream().mapToLong(x -> ((Number) x.get("symbols")).longValue()).sum());
        Set<Object> ids = new HashSet<>();
        recs.records().forEach(x -> assertTrue(ids.add(x.get("execution_id")), "duplicate id " + x.get("execution_id")));
    }

    @Test
    void equivalentCandidateWithMoreStatesAgrees() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        // an unminimised copy: state 8 split into two equivalent states
        CompactMealy<String, String> bigger = mealy(in, 10, t(0, "t", 1, "OK"), t(1, "t", 2, "OK"), t(2, "t", 3, "OK"),
                t(3, "t", 4, "OK"), t(4, "t", 5, "OK"), t(5, "t", 6, "OK"), t(6, "t", 7, "OK"), t(7, "t", 8, "OK"),
                t(7, "p", 7, "ERR"), t(8, "t", 9, "OK"), t(9, "t", 8, "OK"));
        ValidationRun.Result r = validate(ref, bigger, Models.settings());
        assertEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, r.outcome(), String.valueOf(r.reasons()));
    }

    @Test
    void wrongOneStateCycleCounterIsRejectedByTheStructuredFamily() throws IOException {
        List<String> in = distractors(List.of("a", "b", "p"), 8);
        RunConfig.Validation v = Models.settings();
        v.families = List.of("structured");
        ValidationRun.Result r = validate(Models.cycleCounter(in), Models.mealy(in, 1), v);
        assertEquals(ValidationOutcome.DISAGREEMENT, r.outcome());
        assertEquals(1, r.exitCode());
        Map<?, ?> w = (Map<?, ?>) r.json().get("witness");
        assertNotNull(w);
        assertEquals("REPRODUCED", w.get("outcome"));
        assertEquals("ERR", ((List<?>) w.get("observed_outputs")).getLast());
        assertEquals(2, ((List<?>) w.get("confirmations")).size());
    }

    @Test
    void legacyRandomSuiteMissesTheWrongCycleCounterOnThisSeed() throws IOException {
        // the 1.a weakness: 500 random words of length 1..20 do not reach (a·b)^3·p
        List<String> in = distractors(List.of("a", "b", "p"), 8);
        RunConfig.Validation v = Models.settings();
        v.families = List.of("random");
        v.preflight = false;
        ValidationRun.Result r = validate(Models.cycleCounter(in), Models.mealy(in, 1), v);
        assertNotEquals(ValidationOutcome.DISAGREEMENT, r.outcome());
        assertEquals("FINITE_SUITE_EXHAUSTED", ((Map<?, ?>) r.json().get("family_status")).get("random"));
    }

    @Test
    void neighbourCheckpointsCatchTheSeventhRepetition() throws IOException {
        List<String> in = List.of("t", "p");
        RunConfig.Validation v = Models.settings();
        v.families = List.of("structured");
        v.structured.strategies = List.of("cycles");
        ValidationRun.Result r = validate(Models.seventh(in), Models.mealy(in, 1), v);
        assertEquals(ValidationOutcome.DISAGREEMENT, r.outcome());
    }

    @Test
    void twoStepSuffixAndMergedHistoriesAreCaught() throws IOException {
        List<String> prep = distractors(List.of("a"), 22);
        // candidate knows "a" leads somewhere but misses the armed state
        CompactMealy<String, String> missesArming = mealy(prep, 2, t(0, "a", 1, "OK"));
        RunConfig.Validation v = Models.settings();
        v.families = List.of("structured");
        assertEquals(ValidationOutcome.DISAGREEMENT, validate(Models.prepareThenProbe(prep), missesArming, v).outcome());

        Path out2 = tmp.resolve("out2");
        List<String> abc = distractors(List.of("a", "b", "c"), 15);
        CompactMealy<String, String> merged = mealy(abc, 2, t(0, "a", 1, "OK"), t(0, "b", 1, "OK"));
        ValidationScope scope = Models.frozen(tmp.resolve("run2"), "m", merged, Map.of());
        ValidationRun.Result r = ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(Models.mergedHistory(abc))),
                scope, v, 7, Map.of(), ValidationRun.Options.none(), out2, QUIET);
        assertEquals(ValidationOutcome.DISAGREEMENT, r.outcome());
    }

    @Test
    void tinyBudgetIsInconclusiveNeverAgreement() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        RunConfig.Validation v = Models.settings();
        v.totalSymbols = 300;
        v.preflightSymbols = 100;
        ValidationRun.Result r = validate(ref, ref, v);
        assertEquals(ValidationOutcome.INCONCLUSIVE, r.outcome());
        assertEquals(3, r.exitCode());
        assertTrue(r.reasons().stream().anyMatch(x -> x.contains("BUDGET_EXHAUSTED")), String.valueOf(r.reasons()));
        assertTrue(((Number) ((Map<?, ?>) r.json().get("costs")).get("symbols_total")).longValue() <= 300);
    }

    @Test
    void missingContextNeverAccepts() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        Models.frozen(tmp.resolve("run"), "m", ref, Map.of());
        Files.delete(tmp.resolve("run/m_info.json"));
        ValidationScope scope = ValidationScope.load(tmp.resolve("run/m.dot"), null);
        assertFalse(scope.hasContext());
        ValidationRun.Result r = ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(ref)), scope, Models.settings(), 7,
                Map.of(), ValidationRun.Options.none(), tmp.resolve("out"), QUIET);
        assertEquals(ValidationOutcome.INCONCLUSIVE, r.outcome());
        assertTrue(r.reasons().stream().anyMatch(x -> x.startsWith("context:")));
    }

    @Test
    void priorUnresolvedEvidenceBlocksAcceptanceUntilDisposed() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        Map<String, Object> exploration = Map.of("unresolved_evidence", List.of(Map.of("kind", "INCONSISTENT", "execution", "e00042")));
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", ref, Map.of("exploration", exploration));
        assertEquals(1, scope.priorUnresolved().size());
        ValidationRun.Result r = ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(ref)), scope, Models.settings(), 7,
                Map.of(), ValidationRun.Options.none(), tmp.resolve("out"), QUIET);
        assertEquals(ValidationOutcome.INCONCLUSIVE, r.outcome());
        ValidationRun.Result disposed = ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(ref)), scope, Models.settings(),
                7, Map.of(), new ValidationRun.Options(Map.of(0, "reviewed: harness timeout, fixed in harness rev X"), List.of()),
                tmp.resolve("out2"), QUIET);
        assertEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, disposed.outcome(), String.valueOf(disposed.reasons()));
    }

    @Test
    void outputDirectoryMustBeNewAndNotTheRunDirectory() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", ref, Map.of());
        Files.createDirectories(tmp.resolve("busy"));
        Files.writeString(tmp.resolve("busy/x"), "x");
        SulFactory f = SulFactory.of(() -> new MealySimulatorSUL<>(ref));
        assertThrows(IllegalArgumentException.class, () -> ValidationRun.run(f, scope, Models.settings(), 7, Map.of(),
                ValidationRun.Options.none(), tmp.resolve("busy"), QUIET));
        assertThrows(IllegalArgumentException.class, () -> ValidationRun.run(f, scope, Models.settings(), 7, Map.of(),
                ValidationRun.Options.none(), tmp.resolve("run"), QUIET));
    }

    @Test
    void regressionWordsOutsideTheAlphabetAreRejectedWhole() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", ref, Map.of());
        int[] steps = {0};
        SulFactory f = SulFactory.of(() -> new CountingSul(new MealySimulatorSUL<>(ref), steps));
        assertThrows(IllegalArgumentException.class, () -> ValidationRun.run(f, scope, Models.settings(), 7, Map.of(),
                new ValidationRun.Options(Map.of(), List.of(List.of("t", "q"))), tmp.resolve("out"), QUIET));
        assertEquals(0, steps[0]);
    }

    // ---- reset and repeatability

    /** {@code a} sets a flag that RESET does not clear; {@code p} answers ERR while it is set. */
    static final class LeakySul implements SUL<String, String> {
        boolean flag;

        @Override
        public void pre() {}

        @Override
        public void post() {}

        @Override
        public String step(String in) {
            if (in.equals("a")) flag = true;
            return in.equals("p") && flag ? "ERR" : "OK";
        }
    }

    @Test
    void resetLeakWithEqualImmediateOutputFailsThePreflight() throws IOException {
        List<String> in = List.of("a", "p");
        // the candidate a learner would plausibly hold: a arms p within a query
        CompactMealy<String, String> candidate = mealy(in, 2, t(0, "a", 1, "OK"), t(1, "p", 1, "ERR"));
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", candidate, Map.of());
        ValidationRun.Result r = ValidationRun.run(SulFactory.of(LeakySul::new), scope, Models.settings(), 7, Map.of(),
                ValidationRun.Options.none(), tmp.resolve("out"), QUIET);
        assertEquals("FAILED", r.json().get("preflight_status"));
        assertNotEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, r.outcome());
    }

    /** {@code p} alternates OK/ERR across queries: not a function of the input word. */
    static final class FlippingSul implements SUL<String, String> {
        int queries;

        @Override
        public void pre() {
            queries++;
        }

        @Override
        public void post() {}

        @Override
        public String step(String in) {
            return in.equals("p") && queries % 2 == 0 ? "ERR" : "OK";
        }
    }

    @Test
    void inconsistentReplayIsUnresolvedNotAcceptedNorOutvoted() throws IOException {
        List<String> in = List.of("a", "p");
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", mealy(in, 1), Map.of());
        FlippingSul shared = new FlippingSul();
        ValidationRun.Result r = ValidationRun.run(SulFactory.of(() -> shared), scope, Models.settings(), 7, Map.of(),
                ValidationRun.Options.none(), tmp.resolve("out"), QUIET);
        assertEquals(ValidationOutcome.INCONCLUSIVE, r.outcome(), String.valueOf(r.reasons()));
        assertFalse(((List<?>) r.json().get("unresolved")).isEmpty());
        // every confirmation links to an existing initial execution
        Set<Object> ids = new HashSet<>();
        EvidenceReader.read(tmp.resolve("out/validation_executions.jsonl")).records().forEach(x -> ids.add(x.get("execution_id")));
        EvidenceReader.read(tmp.resolve("out/validation_executions.jsonl")).records().stream()
                .filter(x -> x.get("replay_of") != null).forEach(x -> assertTrue(ids.contains(x.get("replay_of"))));
    }

    @Test
    void failingResetIsIncompleteWithItsReason() throws IOException {
        List<String> in = List.of("t", "p");
        CompactMealy<String, String> ref = Models.seventh(in);
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", ref, Map.of());
        AtomicInteger opened = new AtomicInteger();
        SulFactory f = SulFactory.of(() -> {
            // the fresh baseline instances work; the long-lived session's resets fail
            MealySimulatorSUL<String, String> sim = new MealySimulatorSUL<>(ref);
            boolean main = opened.getAndIncrement() == 0;
            return new SUL<>() {
                @Override
                public void pre() {
                    if (main) throw new IllegalStateException("reset refused");
                    sim.pre();
                }

                @Override
                public void post() {
                    sim.post();
                }

                @Override
                public String step(String i) {
                    return sim.step(i);
                }
            };
        });
        ValidationRun.Result r = ValidationRun.run(f, scope, Models.settings(), 7, Map.of(), ValidationRun.Options.none(),
                tmp.resolve("out"), QUIET);
        assertEquals("INCOMPLETE", r.json().get("preflight_status"));
        assertEquals(ValidationOutcome.INCONCLUSIVE, r.outcome());
        assertTrue(((Map<?, ?>) r.json().get("preflight")).toString().contains("reset refused"));
    }

    static final class CountingSul implements SUL<String, String> {
        private final SUL<String, String> inner;
        private final int[] steps;

        CountingSul(SUL<String, String> inner, int[] steps) {
            this.inner = inner;
            this.steps = steps;
        }

        @Override
        public void pre() {
            inner.pre();
        }

        @Override
        public void post() {
            inner.post();
        }

        @Override
        public String step(String i) {
            steps[0]++;
            return inner.step(i);
        }
    }
}
