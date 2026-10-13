package autosdls.core.explore;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongPredicate;

import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * Replays a mismatching prefix on fresh, uncached executions before it may refine the learner.
 * Every replay is kept; the result is {@code REPRODUCED} only when all of them observed exactly
 * the original word — no majority vote masks rare behaviour. Two replays are a starting policy,
 * not a proof of determinism.
 */
public final class Confirmer {

    public enum Outcome { REPRODUCED, INCONSISTENT, NOT_COMPLETED }

    public record Confirmation(Outcome outcome, ProbeObservation initial, List<ProbeObservation> replays, String reason) {

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("schema_version", ProbeObservation.SCHEMA_VERSION);
            m.put("hypothesis_id", initial.hypothesis());
            m.put("initial_execution", initial.id());
            m.put("confirmations", replays.stream().map(ProbeObservation::id).toList());
            m.put("outcome", outcome.name());
            m.put("reason", reason);
            m.put("inputs", initial.mismatchPrefix());
            m.put("observed_outputs", initial.observed());
            m.put("expected_outputs", initial.expected());
            m.put("origin", initial.origin() == null ? null : initial.origin().toJson());
            return m;
        }
    }

    private final ProbeExecutor executor;
    private final int replays;

    public Confirmer(ProbeExecutor executor, int replays) {
        this.executor = executor;
        this.replays = replays;
    }

    /** @param canSpend whether the budget still covers {@code n} more symbols */
    public Confirmation confirm(ProbeObservation initial, CompactMealy<String, String> hyp, LongPredicate canSpend) {
        List<String> word = initial.mismatchPrefix();
        List<ProbeObservation> done = new ArrayList<>();
        for (int r = 0; r < replays; r++) {
            if (!canSpend.test(word.size())) {
                return new Confirmation(Outcome.NOT_COMPLETED, initial, done, "budget exhausted after " + r + " replay(s)");
            }
            ProbeObservation o = executor.execute(word, initial.origin(), hyp, initial.hypothesis(), "confirmation", initial.id());
            done.add(o);
            if (o.completion() == ProbeObservation.Completion.INCOMPLETE) {
                return new Confirmation(Outcome.NOT_COMPLETED, initial, done, o.reason());
            }
            if (!o.observed().equals(initial.observed())) {
                return new Confirmation(Outcome.INCONSISTENT, initial, done,
                        "replay " + o.id() + " observed " + o.observed() + ", initial " + initial.observed());
            }
        }
        return new Confirmation(Outcome.REPRODUCED, initial, done, null);
    }
}
