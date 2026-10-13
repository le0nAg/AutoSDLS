package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/**
 * AUTOSDLS_RESET_TOTAL gate: with the switch off, RESET leaves CryptoLib's global TC ingest
 * buffer (sdls_frame) as the last processed command set it — the harness's startup self-check
 * PING is a reply producer and primes its hdr.pkt_length, so DEACTIVATE_KEY(KEY_A) succeeds
 * from the preloaded Active start (the behaviour every r1-r4 model learned). With the switch
 * on, RESET also clears sdls_frame: the same directive fails against the post-init image,
 * because key management bounds the key list by that field. Skipped when the adapter image is
 * not built ({@code make build-adapter name=cryptolib}, v1.5.0, tag v150-r5).
 */
class ResetTotalGateTest {

    private static final String IMAGE = "autosdls-adapter-cryptolib:v150-r5";

    @Test
    void resetTotalClearsThePrimingFrame() throws Exception {
        assumeTrue(imageExists(IMAGE), "adapter image not built");

        try (Harness primed = Harness.start(IMAGE);
             Harness pristine = Harness.start(IMAGE, "AUTOSDLS_RESET_TOTAL=1")) {
            assertTrue(primed.query("DEACTIVATE_KEY(KEY_A)").startsWith("STATUS 0"),
                    "primed: deactivation succeeds (r1-r4 behaviour)");
            assertTrue(pristine.query("DEACTIVATE_KEY(KEY_A)").startsWith("STATUS -1"),
                    "pristine: deactivation fails against the post-init image");
            assertTrue(pristine.query("DEACTIVATE_KEY(KEY_A)").startsWith("STATUS -1"),
                    "pristine: stable across RESETs, not just the first query");
        }
    }

    /** One adapter process over the line protocol (PROTOCOL.md v1): one line in, one line out. */
    private static final class Harness implements AutoCloseable {

        private final Process process;
        private final PrintWriter out;
        private final BufferedReader in;

        private Harness(Process process) {
            this.process = process;
            this.out = new PrintWriter(process.outputWriter(StandardCharsets.UTF_8), true);
            this.in = process.inputReader(StandardCharsets.UTF_8);
        }

        static Harness start(String image, String... env) throws Exception {
            var cmd = new java.util.ArrayList<>(java.util.List.of("docker", "run", "--rm", "-i"));
            for (String e : env) {
                cmd.add("-e");
                cmd.add(e);
            }
            cmd.add(image);
            Harness h = new Harness(new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.INHERIT).start());
            assertEquals("AUTOSDLS 1 cryptolib", h.request("HELLO"), "HELLO handshake");
            return h;
        }

        String request(String line) throws Exception {
            out.println(line);
            String response = in.readLine();
            if (response == null) {
                throw new IllegalStateException("adapter closed after " + line);
            }
            return response;
        }

        /** RESET, then one STEP; returns the STATUS line. */
        String query(String symbol) throws Exception {
            assertEquals("OK", request("RESET"), "RESET");
            return request("STEP " + symbol);
        }

        @Override
        public void close() {
            process.destroyForcibly();
        }
    }

    private static boolean imageExists(String image) {
        try {
            Process p = new ProcessBuilder("docker", "image", "inspect", image)
                    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }
}
