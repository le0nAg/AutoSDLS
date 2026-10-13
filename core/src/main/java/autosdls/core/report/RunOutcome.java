package autosdls.core.report;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What actually ended learning, independently of the configured oracle.
 *
 * @param exploration the exploration portfolio's outcome (completion of its final round, confirmed
 *                    counterexamples, unresolved evidence), or {@code null} when it was not enabled
 */
public record RunOutcome(Termination termination, boolean finalConformanceCompleted, int conformanceChecks,
                         Map<String, Object> exploration) {

    public enum Termination { CONFORMANCE_COMPLETED, STOP_ON_FIRST, ADAPTER_ABORTED, UNKNOWN }

    public RunOutcome(Termination termination, boolean finalConformanceCompleted, int conformanceChecks) {
        this(termination, finalConformanceCompleted, conformanceChecks, null);
    }

    public RunOutcome withExploration(Map<String, Object> exploration) {
        return new RunOutcome(termination, finalConformanceCompleted, conformanceChecks, exploration);
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("termination", termination.name());
        m.put("final_conformance_completed", finalConformanceCompleted);
        m.put("conformance_checks", conformanceChecks);
        m.put("readout_sufficiency", "UNPROVEN");
        if (exploration != null) m.put("exploration", exploration);
        return m;
    }
}
