package autosdls.core.explore;

import java.util.Map;

/**
 * Where exploration evidence goes as it is produced: every execution (probes and their
 * confirmations) and every counterexample record linking them. Streaming keeps long runs out of
 * memory; {@link InMemoryEvidenceSink} is the test double.
 */
public interface EvidenceSink extends AutoCloseable {

    void execution(ProbeObservation observation);

    void counterexample(Map<String, Object> record);

    @Override
    default void close() {}
}
