package autosdls.core.explore;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One execution on the SUT, kept apart from the hypothesis prediction it was compared with.
 * {@code expected} belongs to hypothesis {@code hypothesis}; {@code observed} belongs to the SUT
 * under this run's configuration and reset. Execution stops at the first mismatch, so
 * {@code executed} may be a prefix of {@code requested}.
 *
 * @param firstMismatch zero-based index of the first differing output, or {@code -1}
 * @param sinkFrom      index of the first {@code REFUSED}/{@code NO_RESPONSE} output, or {@code -1}:
 *                      later outputs are the adapter's virtual sink answers, not physical steps
 * @param reason        why an {@link Completion#INCOMPLETE} execution stopped, else {@code null}
 * @param replayOf      the execution this one replays (a confirmation), else {@code null}
 */
public record ProbeObservation(String id, String purpose, String replayOf, ProbeOrigin origin, int hypothesis,
                               List<String> requested, List<String> executed, List<String> expected,
                               List<String> observed, int firstMismatch, Completion completion, String reason,
                               int sinkFrom, long symbols, long resets, long millis) {

    public enum Completion { MATCHED, MISMATCHED, INCOMPLETE, OBSERVED }

    public static final int SCHEMA_VERSION = 1;

    /** The executed word up to and including the first mismatch: what a confirmation replays. */
    public List<String> mismatchPrefix() {
        return executed.subList(0, firstMismatch + 1);
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("schema_version", SCHEMA_VERSION);
        m.put("execution_id", id);
        m.put("hypothesis_id", hypothesis);
        m.put("purpose", purpose);
        m.put("origin", origin == null ? null : origin.toJson());
        m.put("requested_inputs", requested);
        m.put("executed_inputs", executed);
        m.put("expected_outputs", expected);
        m.put("observed_outputs", observed);
        m.put("first_mismatch", firstMismatch < 0 ? null : firstMismatch);
        m.put("completion", completion.name().toLowerCase());
        m.put("reason", reason);
        m.put("sink_from", sinkFrom < 0 ? null : sinkFrom);
        m.put("symbols", symbols);
        m.put("resets", resets);
        m.put("millis", millis);
        m.put("replay_of", replayOf);
        return m;
    }
}
