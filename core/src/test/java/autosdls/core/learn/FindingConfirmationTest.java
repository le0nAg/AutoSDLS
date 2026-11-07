package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import autosdls.adapter.AdapterException;
import autosdls.core.property.CheckReport;
import autosdls.core.property.Finding;
import autosdls.core.property.Verdict;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;

class FindingConfirmationTest {
    private CheckReport candidate() {
        Finding f = new Finding("T", "T", "SEC", List.of("ref"), "q --a/OK-> BAD",
                List.of("a"), List.of("OK"), false, "", Finding.Evidence.MODEL_CANDIDATE,
                Finding.Impact.NOT_ASSESSED, Finding.Reproduction.NOT_ATTEMPTED, List.of(), List.of());
        CheckReport report = new CheckReport();
        report.put("T", Verdict.VIOLATED, List.of(f));
        return report;
    }

    @Test
    void matchingModelNeedsTwoIndependentExecutions() {
        AtomicInteger executions = new AtomicInteger();
        Finding result = LearnRun.confirm(candidate(), queries -> {
            for (var q : queries) {
                executions.incrementAndGet();
                q.answer(Word.fromSymbols("OK"));
            }
        }).getFirst();
        assertEquals(2, executions.get());
        assertEquals(Finding.Evidence.REPRODUCED, result.evidence());
        assertEquals(Finding.Reproduction.MATCHED, result.reproduction());
    }

    @Test
    void aDifferentSecondExecutionRetainsOnlyAnObservation() {
        AtomicInteger executions = new AtomicInteger();
        Finding result = LearnRun.confirm(candidate(), queries -> {
            for (var q : queries) {
                q.answer(Word.fromSymbols(executions.incrementAndGet() == 1 ? "OK" : "ERROR"));
            }
        }).getFirst();
        assertEquals(2, executions.get());
        assertEquals(Finding.Evidence.OBSERVED, result.evidence());
        assertEquals(Finding.Reproduction.DIFFERED, result.reproduction());
        assertEquals(List.of("ERROR"), result.replayOutputs());
    }

    @Test
    void aModelMismatchIsNotAnObservation() {
        AtomicInteger executions = new AtomicInteger();
        Finding result = LearnRun.confirm(candidate(), queries -> {
            for (var q : queries) {
                executions.incrementAndGet();
                q.answer(Word.fromSymbols("ERROR"));
            }
        }).getFirst();
        assertEquals(1, executions.get());
        assertEquals(Finding.Evidence.MODEL_CANDIDATE, result.evidence());
        assertEquals(Finding.Reproduction.DIFFERED, result.reproduction());
    }

    @Test
    void anInterruptedSecondExecutionDoesNotEraseTheObservation() {
        AtomicInteger executions = new AtomicInteger();
        CheckReport report = candidate();
        assertThrows(AdapterException.class, () -> LearnRun.confirm(report, queries -> {
            for (var q : queries) {
                if (executions.incrementAndGet() == 2) throw new AdapterException("reset failed");
                q.answer(Word.fromSymbols("OK"));
            }
        }));
        assertEquals(Finding.Evidence.OBSERVED, report.findings().get("T").getFirst().evidence());
        assertEquals(Finding.Reproduction.NOT_ATTEMPTED, report.findings().get("T").getFirst().reproduction());
    }
}
