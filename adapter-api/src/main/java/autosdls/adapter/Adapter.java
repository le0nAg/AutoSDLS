package autosdls.adapter;

import java.util.Set;

/**
 * The adapter contract of {@code notes/architecture.md §4.2}: the only component that knows the
 * implementation under test. Everything above this interface speaks abstract symbols only.
 *
 * <p>The reference realisation is {@link LineProtocolAdapter}, which talks {@code PROTOCOL.md}
 * to an external process. Any in-JVM adapter may implement this directly.
 */
public interface Adapter extends AutoCloseable {

    /** Adapter name as announced in {@code HELLO}. */
    String name();

    /** Abstract input symbols this adapter can execute ({@code CAPS}). */
    Set<String> capabilities();

    /**
     * Drive the SUT back to its fixed initial configuration.
     *
     * @throws AdapterException if the adapter answers {@code FAIL}; a failed reset is fatal to
     *         the run, never a normal output (invariant 3).
     */
    void reset();

    /**
     * Execute one abstract input symbol.
     *
     * @return the raw response: a {@link StepResult.Status} carrying the SUT's code, a
     *         {@link StepResult.Refused}, or {@link StepResult.NoResponse} if the adapter died.
     */
    StepResult step(String symbol);

    /** Non-perturbing state readout, or {@code null} if the adapter answers {@code UNSUPPORTED}. */
    String observe();

    @Override
    void close();
}
