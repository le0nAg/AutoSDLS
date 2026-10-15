package autosdls.core.explore;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;

import autosdls.adapter.AdapterException;
import autosdls.core.property.PropertySpec;
import autosdls.core.stress.SulReset;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * Runs probes on the SUT: reset, then one symbol at a time against the hypothesis prediction,
 * stopping at the first mismatch. Every execution goes to the {@link EvidenceSink}. The SUL must
 * be uncached — a cached answer is not an observation. An access mismatch is an ordinary early
 * mismatch: the failing prefix is the evidence. A reset or transport failure is
 * {@link ProbeObservation.Completion#INCOMPLETE}, never an output; an {@link AdapterException}
 * (the run must abort) is recorded and then rethrown.
 */
public final class ProbeExecutor {

    private final SUL<String, String> sul;
    private final EvidenceSink sink;
    private final PrintStream log;
    private final String idPrefix;
    private int next = 1;
    private long symbols;
    private long resets;

    public ProbeExecutor(SUL<String, String> sul, EvidenceSink sink, PrintStream log) {
        this(sul, sink, log, "");
    }

    /** @param idPrefix prepended to execution ids, so executors sharing one sink never collide */
    public ProbeExecutor(SUL<String, String> sul, EvidenceSink sink, PrintStream log, String idPrefix) {
        this.sul = sul;
        this.sink = sink;
        this.log = log;
        this.idPrefix = idPrefix;
    }

    /** Symbols this executor has sent to the SUT (probes and confirmations). */
    public long symbols() { return symbols; }

    /** Reset attempts this executor has sent to the SUT. */
    public long resets() { return resets; }

    public ProbeObservation execute(List<String> word, ProbeOrigin origin, CompactMealy<String, String> hyp, int hypothesis,
                                    String purpose, String replayOf) {
        return execute(word, origin, hyp, hypothesis, purpose, replayOf, true);
    }

    /**
     * @param hyp optional prediction; null records observations without a comparison
     * @param stopAtMismatch {@code false}: run the whole word, still recording the first mismatch
     *                       (a reset check compares the complete observed word, not the prediction)
     */
    public ProbeObservation execute(List<String> word, ProbeOrigin origin, CompactMealy<String, String> hyp, int hypothesis,
                                    String purpose, String replayOf, boolean stopAtMismatch) {
        String id = idPrefix + String.format("e%05d", next++);
        long t0 = System.nanoTime();
        List<String> executed = new ArrayList<>();
        List<String> expected = new ArrayList<>();
        List<String> observed = new ArrayList<>();
        int mismatch = -1;
        int sinkFrom = -1;
        long resetsBefore = resets;
        ProbeObservation.Completion completion = hyp == null ? ProbeObservation.Completion.OBSERVED : ProbeObservation.Completion.MATCHED;
        String reason = null;
        RuntimeException abort = null;
        boolean started = false;
        try {
            try {
                resets += SulReset.reset(sul, log, "explore");
            } catch (RuntimeException e) {
                resets += 3;
                throw e;
            }
            started = true;
            Integer cur = hyp == null ? null : hyp.getInitialState();
            for (String i : word) {
                String exp = cur == null ? null : hyp.getOutput(cur, i);
                String got = sul.step(i);
                symbols++;
                executed.add(i);
                expected.add(exp);
                observed.add(got);
                if (sinkFrom < 0 && PropertySpec.isLostOutput(got)) sinkFrom = executed.size() - 1;
                if (hyp != null && !got.equals(exp) && mismatch < 0) {
                    mismatch = executed.size() - 1;
                    completion = ProbeObservation.Completion.MISMATCHED;
                    if (stopAtMismatch) break;
                }
                cur = cur == null ? null : hyp.getSuccessor(cur, i);
            }
        } catch (RuntimeException e) {
            completion = ProbeObservation.Completion.INCOMPLETE;
            reason = (started ? "transport: " : "reset: ") + e.getMessage();
            mismatch = -1;
            if (e instanceof AdapterException) abort = e;
        } finally {
            if (started) {
                try {
                    sul.post();
                } catch (RuntimeException e) {
                    if (completion != ProbeObservation.Completion.INCOMPLETE) {
                        completion = ProbeObservation.Completion.INCOMPLETE;
                        reason = "post: " + e.getMessage();
                        mismatch = -1;
                    }
                    if (e instanceof AdapterException && abort == null) abort = e;
                }
            }
        }
        ProbeObservation o = new ProbeObservation(id, purpose, replayOf, origin, hypothesis, List.copyOf(word),
                List.copyOf(executed), expected, List.copyOf(observed), mismatch, completion, reason, sinkFrom,
                executed.size(), resets - resetsBefore, (System.nanoTime() - t0) / 1_000_000);
        sink.execution(o);
        if (abort != null) throw abort;
        return o;
    }
}
