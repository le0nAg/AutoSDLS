package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CheckReportTest {

    private static Finding candidate(String input) {
        return new Finding("P", "P", "SEC", List.of("clause"), "bad", List.of(input), List.of("OK"),
                false, "", Finding.Evidence.MODEL_CANDIDATE, Finding.Impact.NOT_ASSESSED,
                Finding.Reproduction.NOT_ATTEMPTED, List.of(), List.of(Map.of("state", "Idle")));
    }

    private static CheckReport merge(Finding first, Finding second) {
        CheckReport report = new CheckReport();
        report.put("P", Verdict.VIOLATED, List.of(first));
        report.mergeEvidence(List.of(second));
        return report;
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aDifferingReplaySurvivesAnObservationInEitherMergeOrder(boolean failureFirst) {
        Finding candidate = candidate("a");
        Finding failed = candidate.notReproduced(List.of("ERROR"));
        Finding observed = candidate.observed();
        CheckReport report = failureFirst ? merge(failed, observed) : merge(observed, failed);

        assertTrue(report.allFindings().contains(failed), "retain the failed attempt and its exact replay outputs");
        assertTrue(report.allFindings().contains(observed), "retain the actual observation as well");
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("P"));
        boolean consistent = report.allFindings().stream().noneMatch(f -> f.reproduction() == Finding.Reproduction.DIFFERED);
        assertFalse(consistent);
        report.put("other", Verdict.HOLDS, List.of());
        report.qualifyForRun(consistent);
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("P"));
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("other"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aMatchingReplayCannotEraseAConflictingAttempt(boolean failureFirst) {
        Finding observed = candidate("a").observed();
        Finding failed = observed.notReproduced(List.of("ERROR"));
        Finding reproduced = observed.confirmed(List.of("OK"));
        CheckReport report = failureFirst ? merge(failed, reproduced) : merge(reproduced, failed);

        assertTrue(report.allFindings().containsAll(List.of(failed, reproduced)));
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("P"));
        report.qualifyForRun(true);
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("P"));
    }

    @Test
    void distinctFailedReplayOutputsSurviveWhileExactDuplicatesAreDeduplicated() {
        Finding observed = candidate("a").observed();
        Finding failed = observed.notReproduced(List.of("ERROR"));
        Finding refused = observed.notReproduced(List.of("REFUSED"));
        CheckReport report = merge(failed, refused);
        report.mergeEvidence(List.of(failed, refused));

        assertEquals(List.of(failed, refused), report.allFindings());
        assertEquals(Verdict.INCONCLUSIVE, report.verdict("P"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void consistentEvidenceStillKeepsTheStrongestRecord(boolean reproducedFirst) {
        Finding observed = candidate("a").observed();
        Finding reproduced = observed.confirmed(List.of("OK"));
        CheckReport report = reproducedFirst ? merge(reproduced, observed) : merge(observed, reproduced);

        assertEquals(List.of(reproduced), report.allFindings());
        assertEquals(Verdict.VIOLATED, report.verdict("P"));
    }

    @Test
    void anIndependentUncontradictedWitnessCanStillEstablishAViolation() {
        Finding failed = candidate("a").observed().notReproduced(List.of("ERROR"));
        Finding reproduced = candidate("b").observed().confirmed(List.of("OK"));
        CheckReport report = merge(failed, reproduced);

        assertTrue(report.allFindings().containsAll(List.of(failed, reproduced)));
        report.qualifyForRun(false);
        assertEquals(Verdict.VIOLATED, report.verdict("P"));
    }
}
