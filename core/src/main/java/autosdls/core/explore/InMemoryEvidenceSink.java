package autosdls.core.explore;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Keeps every record in memory (tests, short runs). */
public final class InMemoryEvidenceSink implements EvidenceSink {

    private final List<ProbeObservation> executions = new ArrayList<>();
    private final List<Map<String, Object>> counterexamples = new ArrayList<>();

    @Override
    public void execution(ProbeObservation observation) {
        executions.add(observation);
    }

    @Override
    public void counterexample(Map<String, Object> record) {
        counterexamples.add(record);
    }

    public List<ProbeObservation> executions() {
        return executions;
    }

    public List<Map<String, Object>> counterexamples() {
        return counterexamples;
    }
}
