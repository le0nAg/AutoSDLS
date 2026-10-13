package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Task 3: each unresponsive transport boundary must end within its configured limit, and timeout,
 * process exit and malformed response must stay distinguishable. The @Timeout on each test is the
 * safety net — every scenario is expected to return well inside it via the adapter's own limits.
 */
class LineProtocolAdapterTimeoutTest {

    private static final Timeouts FAST = Timeouts.perRequest(400); // 400ms per interaction

    private static LineProtocolAdapter bash(String script, Timeouts t) {
        return new LineProtocolAdapter(List.of("bash", "-c", script), null, t);
    }

    @Test
    @Timeout(10)
    void hangOnStepTimesOutDistinctlyAndTerminates() {
        // HELLO, CAPS, RESET answered; then the STEP read hangs.
        LineProtocolAdapter a = bash(
                "read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; echo OK; read; sleep 10", FAST);
        a.reset();
        StepResult r = a.step("REKEY_SA(SPI_1,KEY_A)");
        assertInstanceOf(StepResult.NoResponse.class, r);
        assertTrue(((StepResult.NoResponse) r).reason().contains("timeout"), r.toString());
        assertFalse(a.alive(), "a timed-out adapter must be terminated");
        a.close();
    }

    @Test
    @Timeout(10)
    void hangOnResetTimesOutAsAdapterException() {
        LineProtocolAdapter a = bash("read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; sleep 10", FAST);
        AdapterException e = assertThrows(AdapterException.class, a::reset);
        assertTrue(e.getMessage().contains("timed out"), e.getMessage());
        a.close();
    }

    @Test
    @Timeout(10)
    void hangOnStartupTimesOut() {
        LineProtocolAdapter a = bash("sleep 10", FAST); // never answers HELLO
        AdapterException e = assertThrows(AdapterException.class, a::reset);
        assertTrue(e.getMessage().contains("startup") || e.getMessage().contains("timed out"), e.getMessage());
        a.close();
    }

    @Test
    @Timeout(10)
    void processExitIsDistinctFromTimeout() {
        LineProtocolAdapter a = bash(
                "read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; echo OK; read; exit 3", FAST);
        a.reset();
        StepResult r = a.step("X");
        assertInstanceOf(StepResult.NoResponse.class, r);
        String reason = ((StepResult.NoResponse) r).reason();
        assertTrue(reason.contains("closed stdout") || reason.contains("not running"), reason);
        assertFalse(reason.contains("timeout"), "process exit must not be reported as a timeout: " + reason);
        a.close();
    }

    @Test
    @Timeout(10)
    void malformedResponseIsDistinctFromTimeout() {
        LineProtocolAdapter a = bash(
                "read; echo 'AUTOSDLS 1 x'; read; echo CAPS; read; echo OK; read; echo GARBAGE", FAST);
        a.reset();
        StepResult r = a.step("X");
        assertInstanceOf(StepResult.NoResponse.class, r);
        assertTrue(((StepResult.NoResponse) r).reason().contains("unexpected response"), r.toString());
        a.close();
    }

    @Test
    void dockerRunGetsAContainerNameForCleanup() {
        assertTrue(LineProtocolAdapter.isDockerRun(List.of("docker", "run", "-i", "--rm", "img")));
        assertTrue(LineProtocolAdapter.isDockerRun(List.of("/usr/bin/docker", "run", "img")));
        assertFalse(LineProtocolAdapter.isDockerRun(List.of("./harness/sdls-harness")));
        assertFalse(LineProtocolAdapter.isDockerRun(List.of("docker", "ps")));

        List<String> injected = LineProtocolAdapter.injectName(List.of("docker", "run", "-i", "--rm", "img"), "autosdls-abc");
        assertEquals(List.of("docker", "run", "--name", "autosdls-abc", "-i", "--rm", "img"), injected);
    }
}
