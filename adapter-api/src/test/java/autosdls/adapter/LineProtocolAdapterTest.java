package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class LineProtocolAdapterTest {

    @Test
    void handshakeCapsResetStepObserveQuit() throws Exception {
        AdapterDescriptor d = TemplateHarness.descriptor();
        try (LineProtocolAdapter a = d.open()) {
            assertEquals("template", a.name());
            assertTrue(a.capabilities().contains("START_SA(SPI_1)"));
            a.reset();

            StepResult r = a.step("REKEY_SA(SPI_1, KEY_A)"); // whitespace stripped on the wire
            assertInstanceOf(StepResult.Status.class, r);
            assertEquals(0, ((StepResult.Status) r).code());

            r = a.step("START_SA(SPI_1)");
            assertEquals(0, ((StepResult.Status) r).code());
            r = a.step("START_SA(SPI_1)");
            assertEquals(-57, ((StepResult.Status) r).code());

            assertInstanceOf(StepResult.Refused.class, a.step("STOP_SA(SPI_CTRL)"));
            assertEquals("FSR sa_state=3", a.observe()); // non-perturbing: still Operational
        }
    }

    @Test
    void wrongNameIsRejected() {
        LineProtocolAdapter a = new LineProtocolAdapter(
                List.of(TemplateHarness.dir().resolve("harness/fake-harness.sh").toString()), "someone-else");
        assertThrows(AdapterException.class, a::name);
        a.close();
    }

    @Test
    void deadProcessBecomesNoResponse() {
        // A harness that answers HELLO/CAPS/RESET then exits on the first STEP.
        LineProtocolAdapter a = new LineProtocolAdapter(List.of("bash", "-c",
                "read; echo 'AUTOSDLS 1 dying'; read; echo CAPS; read; echo OK; read; exit 3"), "dying");
        a.reset();
        assertInstanceOf(StepResult.NoResponse.class, a.step("X"));
        assertInstanceOf(StepResult.NoResponse.class, a.step("Y"));
        a.close();
    }

    @Test
    void failedResetIsFatal() {
        LineProtocolAdapter a = new LineProtocolAdapter(List.of("bash", "-c",
                "read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; echo 'FAIL store busy'; read; echo BYE"), "x");
        assertThrows(AdapterException.class, a::reset);
        a.close();
    }

    @Test
    void processDyingBeforeResetIsRestarted() throws Exception {
        // The first generation answers one STEP, then dies on the next RESET without answering it (a
        // crash surfacing only at reset); every later generation is healthy.
        java.nio.file.Path flag = java.nio.file.Files.createTempFile("autosdls-gen", "");
        java.nio.file.Files.delete(flag);
        String script = "read; echo 'AUTOSDLS 1 x'; read; echo CAPS A; read; echo OK; "
                + "if [ ! -e '" + flag + "' ]; then touch '" + flag + "'; read; echo 'STATUS 0'; read; exit 9; fi; "
                + "while read l; do case $l in RESET) echo OK;; STEP*) echo 'STATUS 0';; QUIT) echo BYE; exit 0;; esac; done";
        LineProtocolAdapter a = new LineProtocolAdapter(List.of("bash", "-c", script), "x");
        try {
            a.reset();
            assertEquals(0, ((StepResult.Status) a.step("A")).code());
            a.reset(); // the process dies on RESET: restart, not a fatal AdapterException
            assertEquals(1, a.restarts());
            assertEquals(0, ((StepResult.Status) a.step("A")).code());
        } finally {
            a.close();
            java.nio.file.Files.deleteIfExists(flag);
        }
    }

    @Test
    void resetDyingTwiceIsFatal() {
        LineProtocolAdapter a = new LineProtocolAdapter(List.of("bash", "-c",
                "read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; exit 4"), "x");
        assertThrows(AdapterException.class, a::reset);
        a.close();
    }
}
