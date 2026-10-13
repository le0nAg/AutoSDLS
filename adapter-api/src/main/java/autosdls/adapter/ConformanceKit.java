package autosdls.adapter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;

/**
 * {@code PROTOCOL.md §7}: the checks a harness must pass to be called compliant. Runs against
 * the real process described by an {@link AdapterDescriptor}; a vendor runs this without any
 * other part of AutoSDLS.
 */
public final class ConformanceKit {

    public record Check(String id, boolean passed, String detail) {
        @Override
        public String toString() {
            return (passed ? "PASS " : "FAIL ") + id + (detail == null || detail.isEmpty() ? "" : " — " + detail);
        }
    }

    private ConformanceKit() {}

    /**
     * @param inputAlphabet the run's abstract input alphabet; {@code CAPS} must be a subset.
     *                      Pass {@code null} to skip that check.
     */
    public static List<Check> run(AdapterDescriptor d, Collection<String> inputAlphabet) {
        List<Check> checks = new ArrayList<>();
        LineProtocolAdapter a = d.open();
        try {
            // HELLO + version + name
            try {
                String name = a.name();
                checks.add(new Check("hello", true, "AUTOSDLS 1 " + name));
            } catch (AdapterException e) {
                checks.add(new Check("hello", false, e.getMessage()));
                return checks; // nothing else can be checked
            }

            // CAPS: non-empty; symbols outside this alphabet are reported, not failed — an adapter
            // may support more than one alphabet file lists, the core simply restricts to the overlap.
            Set<String> caps = a.capabilities();
            if (inputAlphabet == null) {
                checks.add(new Check("caps", !caps.isEmpty(), caps.size() + " symbols"));
            } else {
                List<String> wire = inputAlphabet.stream().map(Symbols::toWire).toList();
                List<String> extra = caps.stream().filter(c -> !wire.contains(c)).toList();
                long overlap = caps.size() - extra.size();
                checks.add(new Check("caps", overlap > 0, overlap + " of " + caps.size() + " symbols in this alphabet"
                        + (extra.isEmpty() ? "" : "; not in it: " + extra)));
            }

            // RESET twice
            for (int i = 1; i <= 2; i++) {
                try {
                    a.reset();
                    checks.add(new Check("reset-" + i, true, "OK"));
                } catch (AdapterException e) {
                    checks.add(new Check("reset-" + i, false, e.getMessage()));
                }
            }

            // Unknown symbol must not kill the process
            StepResult r = a.step("__AUTOSDLS_UNKNOWN_SYMBOL__");
            boolean ok = !(r instanceof StepResult.NoResponse) && a.alive();
            checks.add(new Check("step-unknown", ok, r.toString()));

            // Unknown request must be answered with ERROR
            try {
                String resp = a.raw("__NOT_A_REQUEST__");
                checks.add(new Check("unknown-request", resp.startsWith("ERROR"), resp));
            } catch (IOException e) {
                checks.add(new Check("unknown-request", false, e.getMessage()));
            }

            // One STEP per declared capability, after a reset, must answer STATUS or REFUSED
            if (!caps.isEmpty()) {
                a.reset();
                int answered = 0;
                String firstBad = null;
                for (String c : caps) {
                    StepResult sr = a.step(c);
                    if (sr instanceof StepResult.NoResponse) {
                        firstBad = c + ": " + sr;
                        break;
                    }
                    answered++;
                }
                checks.add(new Check("step-caps", firstBad == null,
                        firstBad == null ? answered + " symbols answered" : firstBad));
            }

            // OBSERVE
            String fsr = a.observe();
            if (d.observe()) {
                checks.add(new Check("observe", fsr != null, fsr == null ? "adapter.yaml says fsr, harness says UNSUPPORTED" : fsr));
            } else {
                checks.add(new Check("observe", a.alive(), fsr == null ? "UNSUPPORTED" : fsr));
            }
        } finally {
            a.close();
        }
        checks.add(new Check("quit", a.exitCode() == 0, "exit code " + a.exitCode()));
        return checks;
    }

    public static boolean allPassed(List<Check> checks) {
        return checks.stream().allMatch(Check::passed);
    }
}
