package autosdls.core.stress;

import java.io.PrintStream;

import de.learnlib.sul.SUL;

/** The reset every stress or exploration trial starts with, shared so both retry the same way. */
public final class SulReset {

    private SulReset() {}

    /**
     * {@code pre()} with a short retry: a SUT that crashed on the last step of the previous trial
     * (already recorded as {@code NO_RESPONSE}) may still be going down when the next RESET
     * arrives; the adapter restarts it on the next attempt.
     *
     * @return the number of attempts it took (each one is a reset sent to the SUT)
     */
    public static int reset(SUL<String, String> sul, PrintStream log, String tag) {
        RuntimeException last = null;
        for (int attempt = 1; attempt <= 3; attempt++) {
            try {
                sul.pre();
                return attempt;
            } catch (RuntimeException e) {
                last = e;
                log.println("[" + tag + "] reset failed (attempt " + attempt + "/3): " + e.getMessage());
                try {
                    Thread.sleep(500L * attempt);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
        throw last;
    }
}
