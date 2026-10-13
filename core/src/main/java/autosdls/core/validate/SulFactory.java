package autosdls.core.validate;

import java.util.List;
import java.util.function.Supplier;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.AdapterSUL;
import autosdls.adapter.LineProtocolAdapter;
import autosdls.adapter.ResetObservationCheck;
import autosdls.adapter.TraceLog;
import de.learnlib.sul.SUL;

/**
 * Opens SUT sessions for validation. Each {@link #open()} is a fresh instance — for an adapter, a
 * new harness process — so a reset check can compare against a SUT that has seen nothing. No
 * session is ever cached.
 */
public interface SulFactory {

    Session open();

    /**
     * The adapter's own readout check ({@code ResetObservationCheck}) against these histories, or
     * {@code null} when the SUT offers no OBSERVE readout.
     */
    default List<ResetObservationCheck.Check> readoutCheck(List<String> continuation, List<List<String>> histories) {
        return null;
    }

    interface Session extends AutoCloseable {
        SUL<String, String> sul();

        /** Raw adapter responses for the steps of this session, or {@code null} (simulators). */
        default TraceLog traceLog() {
            return null;
        }

        /** Harness restarts so far (a process that died and was started again). */
        default int restarts() {
            return 0;
        }

        @Override
        default void close() {}
    }

    /** Sessions over SULs from {@code supplier} — simulators and test doubles. */
    static SulFactory of(Supplier<SUL<String, String>> supplier) {
        return () -> {
            SUL<String, String> s = supplier.get();
            return () -> s;
        };
    }

    /** A new harness process per session. */
    static SulFactory adapter(AdapterDescriptor d) {
        return new SulFactory() {
            @Override
            public Session open() {
                LineProtocolAdapter a = d.open();
                AdapterSUL sul = new AdapterSUL(a, d);
                return new Session() {
                    @Override
                    public SUL<String, String> sul() {
                        return sul;
                    }

                    @Override
                    public TraceLog traceLog() {
                        return sul.traceLog();
                    }

                    @Override
                    public int restarts() {
                        return a.restarts();
                    }

                    @Override
                    public void close() {
                        a.close();
                    }
                };
            }

            @Override
            public List<ResetObservationCheck.Check> readoutCheck(List<String> continuation, List<List<String>> histories) {
                return d.observe() ? ResetObservationCheck.run(d::open, continuation, histories) : null;
            }
        };
    }
}
