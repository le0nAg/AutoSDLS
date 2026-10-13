package autosdls.adapter;

import java.util.Map;

import de.learnlib.sul.SUL;

/**
 * The bridge between LearnLib and an {@link Adapter}: abstract symbols in, abstract outputs out.
 * Owns the sink semantics of {@code PROTOCOL.md §2} — once a query is dead (adapter died or
 * refused), every further symbol of that query maps to the same sink output and the adapter is
 * not contacted again until the next {@link #pre()}.
 */
public final class AdapterSUL implements ReadoutSUL {

    private final Adapter adapter;
    private final AdapterDescriptor descriptor;
    private final TraceLog log = new TraceLog();
    private String sink; // null while the current query is alive

    public AdapterSUL(Adapter adapter, AdapterDescriptor descriptor) {
        this.adapter = adapter;
        this.descriptor = descriptor;
    }

    @Override
    public void pre() {
        sink = null;
        log.newQuery();
        adapter.reset(); // throws AdapterException on FAIL — deliberately not caught
    }

    @Override
    public void post() {
        // The adapter stays up across queries; RESET in pre() does the work.
    }

    @Override
    public String step(String symbol) {
        if (sink != null) {
            log.record(symbol, "(dead query)", "(none)", sink);
            return sink;
        }
        String wire = Symbols.toWire(symbol);
        StepResult r = adapter.step(symbol);
        String out;
        String concreteOut;
        if (r instanceof StepResult.Status s) {
            out = descriptor.mapStatus(s.code());
            concreteOut = "STATUS " + s.code() + (s.token() == null ? "" : " " + s.token());
        } else if (r instanceof StepResult.Refused ref) {
            out = sink = AdapterDescriptor.OUT_REFUSED;
            concreteOut = "REFUSED " + ref.reason();
        } else {
            StepResult.NoResponse nr = (StepResult.NoResponse) r;
            out = sink = AdapterDescriptor.OUT_NO_RESPONSE;
            concreteOut = "(no response: " + nr.reason() + ")";
        }
        log.record(symbol, wire, concreteOut, out);
        return out;
    }

    /** {@code OBSERVE}, parsed; empty once the query is dead (the adapter is not contacted again). */
    @Override
    public Map<String, String> readout() {
        if (sink != null) {
            return Map.of();
        }
        return AdapterDescriptor.parseObserve(adapter.observe());
    }

    @Override
    public boolean canFork() {
        return false; // one SUT instance per adapter process
    }

    public TraceLog traceLog() {
        return log;
    }

    public Adapter adapter() {
        return adapter;
    }
}
