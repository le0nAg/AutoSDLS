package autosdls.adapter;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@code PROTOCOL.md §4 rule 1} asks {@code RESET} to return the SUT to its initial state, but the
 * {@link ConformanceKit} only calls {@code RESET} twice from the baseline. This check validates
 * {@code RESET} and {@code OBSERVE} against adversarial histories: it drives a history that changes
 * state, RESETs, then compares the readout <em>and a valid continuation</em> against a fresh
 * process. Immediate readout equality alone is not trusted — the continuation must reproduce too, a
 * partial reset (state that survives {@code RESET}) shows up as a divergence in one or the other.
 * It also checks that repeated {@code OBSERVE} does not perturb later responses.
 *
 * <p>Generic and target-independent: the histories, the continuation and the reset policy are the
 * caller's (the reset policy is whatever the adapter process is configured with, e.g. the
 * {@code AUTOSDLS_RESET} env). Each fresh process is a new generation; a {@code RESET} that fails
 * ends that history and is retained as a {@code FAIL}, and the next history opens a new generation.
 * This establishes no claim of reset correctness for histories it did not exercise.
 */
public final class ResetObservationCheck {

    public record Check(String id, boolean passed, String detail) {
        @Override
        public String toString() {
            return (passed ? "PASS " : "FAIL ") + id + (detail == null || detail.isEmpty() ? "" : " — " + detail);
        }
    }

    private ResetObservationCheck() {}

    /** Behaviour-level rendering of one STEP outcome (the status code, not the free-text token). */
    private static String canon(StepResult r) {
        if (r instanceof StepResult.Status s) {
            return "STATUS " + s.code();
        }
        if (r instanceof StepResult.Refused) {
            return "REFUSED";
        }
        return "NO_RESPONSE";
    }

    private static List<String> apply(LineProtocolAdapter a, List<String> syms) {
        List<String> out = new ArrayList<>(syms.size());
        for (String s : syms) {
            out.add(canon(a.step(s)));
        }
        return out;
    }

    /**
     * @param factory      opens a fresh adapter process (a new generation) on each call
     * @param continuation a valid symbol sequence replayed after each RESET to compare behaviour;
     *                     empty = compare the post-reset readout only
     * @param histories    adversarial prefixes; each is driven, then RESET, then compared
     */
    public static List<Check> run(Supplier<LineProtocolAdapter> factory,
                                  List<String> continuation, List<List<String>> histories) {
        List<Check> checks = new ArrayList<>();

        // Reference: a fresh process, RESET, baseline readout, then the continuation.
        String baseObs;
        List<String> baseOut;
        LineProtocolAdapter ref = factory.get();
        try {
            ref.reset();
            baseObs = ref.observe();
            baseOut = apply(ref, continuation);
            checks.add(new Check("reference", true,
                    "readout after reset=" + baseObs + "; continuation=" + baseOut));
        } catch (AdapterException e) {
            checks.add(new Check("reference", false, "baseline reset/continuation failed: " + e.getMessage()));
            ref.close();
            return checks; // nothing to compare against
        } finally {
            ref.close();
        }

        // OBSERVE idempotence: repeated OBSERVE must change neither the readout nor later responses.
        LineProtocolAdapter obs = factory.get();
        try {
            obs.reset();
            String o1 = obs.observe();
            String o2 = obs.observe();
            String o3 = obs.observe();
            boolean stable = Objects.equals(o1, o2) && Objects.equals(o2, o3) && Objects.equals(o1, baseObs);
            List<String> after = apply(obs, continuation);
            boolean contSame = after.equals(baseOut);
            String detail = stable
                    ? (contSame ? "3×OBSERVE stable (" + o1 + "); continuation unchanged"
                                : "continuation changed after repeated OBSERVE: " + after + " vs baseline " + baseOut)
                    : "OBSERVE perturbs the readout across calls: " + o1 + " / " + o2 + " / " + o3;
            checks.add(new Check("observe-idempotent", stable && contSame, detail));
        } finally {
            obs.close();
        }

        // Each history: drive it, RESET (the operation under test), compare readout + continuation.
        int gen = 0;
        for (List<String> h : histories) {
            gen++;
            LineProtocolAdapter a = factory.get(); // a new process generation
            String id = "reset-after[gen" + gen + "]";
            try {
                a.reset();
                apply(a, h);   // drive the adversarial history (outputs not compared, only the effect)
                a.reset();     // the RESET under test
                String obsH = a.observe();
                List<String> outH = apply(a, continuation);
                boolean readoutOk = Objects.equals(obsH, baseObs);
                boolean contOk = outH.equals(baseOut);
                String detail;
                if (readoutOk && contOk) {
                    detail = "history " + h + ": readout and continuation match the fresh baseline";
                } else if (!readoutOk) {
                    detail = "history " + h + ": readout after reset=" + obsH + " != baseline " + baseObs
                            + (contOk ? "" : "; continuation also differs " + outH + " vs " + baseOut);
                } else {
                    detail = "history " + h + ": continuation " + outH + " != baseline " + baseOut
                            + " (readout matched — immediate equality alone is insufficient)";
                }
                checks.add(new Check(id, readoutOk && contOk, detail));
            } catch (AdapterException e) {
                checks.add(new Check(id, false, "RESET failed on history " + h + ": " + e.getMessage()
                        + " (failed attempt retained; the next history opens a new generation)"));
            } finally {
                a.close();
            }
        }
        return checks;
    }

    public static boolean allPassed(List<Check> checks) {
        return checks.stream().allMatch(Check::passed);
    }
}
