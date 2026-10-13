package autosdls.core.explore;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Where a probe came from: {@code RESET · access · experiment · continuation}. Provenance only —
 * the full input word of the {@link Probe} is the reproduction, this decomposition is not needed
 * to replay it.
 *
 * @param checkpoint the repetition count of a cycle experiment, else {@code null}
 */
public record ProbeOrigin(String strategy, int hypothesis, List<String> access, List<String> experiment,
                          Integer checkpoint, List<String> continuation) {

    public ProbeOrigin {
        access = List.copyOf(access);
        experiment = List.copyOf(experiment);
        continuation = List.copyOf(continuation);
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("strategy", strategy);
        m.put("hypothesis", hypothesis);
        m.put("access", access);
        m.put("experiment", experiment);
        m.put("checkpoint", checkpoint);
        m.put("continuation", continuation);
        return m;
    }
}
