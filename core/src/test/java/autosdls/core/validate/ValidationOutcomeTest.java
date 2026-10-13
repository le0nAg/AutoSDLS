package autosdls.core.validate;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import autosdls.core.explore.ExplorationOracle.Status;

/** The acceptance policy as a decision table. */
class ValidationOutcomeTest {

    private static final Map<String, Status> DONE = Map.of("random", Status.FINITE_SUITE_EXHAUSTED,
            "structured", Status.FINITE_SUITE_EXHAUSTED);
    private static final Set<String> REQUIRED = Set.of("random", "structured");

    private static ValidationOutcome decide(List<String> context, ResetPreflight.Status preflight, Map<String, Status> families,
                                            boolean witness, int unresolved, int prior, boolean raw, boolean unchanged) {
        return ValidationOutcome.decide(context, List.of(), preflight, families, REQUIRED, witness, unresolved, prior, raw, unchanged)
                .outcome();
    }

    @Test
    void agreementNeedsEveryCondition() {
        assertEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, decide(List.of(), ResetPreflight.Status.PASSED, DONE, false, 0, 0, false, true));
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of("no context"), ResetPreflight.Status.PASSED, DONE, false, 0, 0, false, true));
        for (ResetPreflight.Status p : List.of(ResetPreflight.Status.FAILED, ResetPreflight.Status.INCONSISTENT,
                ResetPreflight.Status.INCOMPLETE, ResetPreflight.Status.SKIPPED)) {
            assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), p, DONE, false, 0, 0, false, true), p.name());
        }
        for (Status s : List.of(Status.BUDGET_EXHAUSTED, Status.GENERATION_CUTOFF, Status.INTERRUPTED, Status.PREEMPTED)) {
            assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED,
                    Map.of("random", Status.FINITE_SUITE_EXHAUSTED, "structured", s), false, 0, 0, false, true), s.name());
        }
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED,
                Map.of("random", Status.FINITE_SUITE_EXHAUSTED), false, 0, 0, false, true));
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED, DONE, false, 1, 0, false, true));
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED, DONE, false, 0, 1, false, true));
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED, DONE, false, 0, 0, true, true));
        assertEquals(ValidationOutcome.INCONCLUSIVE, decide(List.of(), ResetPreflight.Status.PASSED, DONE, false, 0, 0, false, false));
        assertEquals(ValidationOutcome.INCONCLUSIVE, ValidationOutcome.decide(List.of(), List.of("image_id: a -> b"),
                ResetPreflight.Status.PASSED, DONE, REQUIRED, false, 0, 0, false, true).outcome());
    }

    @Test
    void reproducedDisagreementWinsTheHeadlineButKeepsTheOtherReasons() {
        ValidationOutcome.Decision d = ValidationOutcome.decide(List.of(), List.of(), ResetPreflight.Status.FAILED,
                Map.of("random", Status.PREEMPTED, "structured", Status.COUNTEREXAMPLE_FOUND), REQUIRED, true, 2, 0, false, true);
        assertEquals(ValidationOutcome.DISAGREEMENT, d.outcome());
        assertEquals(4, d.reasons().size(), String.valueOf(d.reasons()));
    }
}
