package autosdls.adapter;

/**
 * Transport time limits for a {@link LineProtocolAdapter} (PROTOCOL.md §4). {@code 0} means
 * unbounded — the historical behaviour, kept as the default so a valid adapter that answers
 * promptly is unaffected. A limit bounds one interaction: exceeding it identifies an
 * <em>unresponsive</em> interaction and forces the process (and its container) down; it does not by
 * itself establish a crash or a vulnerability.
 *
 * @param startupMs  handshake (HELLO + CAPS) on process start
 * @param requestMs  a single request/response: STEP, RESET, OBSERVE, raw
 * @param shutdownMs QUIT on close, and the cleanup allowance for tearing a process/container down
 */
public record Timeouts(long startupMs, long requestMs, long shutdownMs) {

    public static final Timeouts UNBOUNDED = new Timeouts(0, 0, 0);

    public Timeouts {
        if (startupMs < 0 || requestMs < 0 || shutdownMs < 0) {
            throw new IllegalArgumentException("timeouts must be >= 0 (0 = unbounded): " + startupMs
                    + "/" + requestMs + "/" + shutdownMs);
        }
    }

    /** Symmetric limit on every interaction; a fixed 2s cleanup allowance for teardown. */
    public static Timeouts perRequest(long ms) {
        return new Timeouts(ms, ms, Math.max(ms, 2000));
    }

    public boolean bounded() {
        return startupMs > 0 || requestMs > 0 || shutdownMs > 0;
    }
}
