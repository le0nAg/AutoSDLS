package autosdls.adapter;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Transport only: speaks {@code PROTOCOL.md} v1 to an adapter process over stdio and knows
 * nothing about SDLS. Port of the {@code SdlsLineProtocolSUL} skeleton.
 *
 * <p>The process is started lazily on the first {@link #reset()} and restarted if it died. A
 * crash mid-query surfaces as {@link StepResult.NoResponse}; the next reset brings it back, also
 * when the death is only noticed by {@code RESET} itself ({@link #restarts()} counts those).
 *
 * <p>Every interaction can be time-bounded ({@link Timeouts}; unbounded by default). A read that
 * exceeds its limit means the interaction is unresponsive: the adapter is force-terminated — and,
 * when it is a {@code docker run}, its container is removed by an injected {@code --name}, so a
 * killed docker client never leaves a live instance behind. Timeout, process exit, malformed
 * response and refusal stay distinguishable (the {@code NoResponse}/{@code AdapterException}
 * reason names which one).
 */
public final class LineProtocolAdapter implements Adapter {

    public static final int PROTOCOL_VERSION = 1;

    private final List<String> command;
    private final String expectedName;
    private final Timeouts timeouts;
    private final String containerName; // non-null iff `command` is a docker-run we can `docker rm`

    private Process proc;
    private BufferedWriter out;
    private BufferedReader in;
    private ExecutorService reader; // single-thread; bounds each blocking readLine
    private String name;
    private Set<String> caps;
    private int restarts; // processes restarted by reset() after dying under it

    /** A read that exceeded its {@link Timeouts} limit — an unresponsive interaction, not a crash. */
    static final class TimeoutSignal extends IOException {
        TimeoutSignal(String message) {
            super(message);
        }
    }

    public LineProtocolAdapter(List<String> command, String expectedName) {
        this(command, expectedName, Timeouts.UNBOUNDED);
    }

    /**
     * @param command      how to start the adapter process (e.g. {@code docker run -i --rm img})
     * @param expectedName name from {@code adapter.yaml}; {@code HELLO} must agree, or {@code null}
     * @param timeouts     per-interaction time limits ({@link Timeouts#UNBOUNDED} = never time out)
     */
    public LineProtocolAdapter(List<String> command, String expectedName, Timeouts timeouts) {
        this.timeouts = timeouts == null ? Timeouts.UNBOUNDED : timeouts;
        this.expectedName = expectedName;
        String cname = null;
        List<String> cmd = command;
        if (isDockerRun(command) && !command.contains("--name")) {
            cname = "autosdls-" + UUID.randomUUID();
            cmd = injectName(command, cname);
        }
        this.command = List.copyOf(cmd);
        this.containerName = cname;
    }

    @Override
    public String name() {
        ensureStarted();
        return name;
    }

    @Override
    public Set<String> capabilities() {
        ensureStarted();
        return caps;
    }

    @Override
    public void reset() {
        ensureStarted();
        String r;
        try {
            r = exchange("RESET", timeouts.requestMs());
        } catch (TimeoutSignal e) {
            throw new AdapterException("RESET timed out after " + timeouts.requestMs()
                    + "ms (unresponsive; the process was terminated, next query is a new generation)", e);
        } catch (IOException e) {
            // The process died under us: a crash of the previous query that surfaced after its last
            // answer, or RESET itself tripping on memory that query corrupted. A fresh process is a
            // total reset, so restart once; a second death is fatal.
            terminate();
            restarts++;
            System.err.println("[adapter] RESET: process died (" + e.getMessage() + "); restarted (#" + restarts + ")");
            ensureStarted();
            try {
                r = exchange("RESET", timeouts.requestMs());
            } catch (IOException again) {
                throw new AdapterException("RESET: adapter process died, and again after a restart", again);
            }
        }
        if (!"OK".equals(r)) {
            throw new AdapterException("RESET returned '" + r + "' (a partial reset corrupts every later query)");
        }
    }

    @Override
    public StepResult step(String symbol) {
        if (!alive()) {
            return new StepResult.NoResponse("adapter process not running");
        }
        String line;
        try {
            line = exchange("STEP " + Symbols.toWire(symbol), timeouts.requestMs());
        } catch (TimeoutSignal e) {
            return new StepResult.NoResponse("timeout after " + timeouts.requestMs()
                    + "ms (unresponsive; not proof of a crash)");
        } catch (IOException e) {
            return new StepResult.NoResponse(e.getMessage());
        }
        String[] t = line.split(" ", 3);
        switch (t[0]) {
            case "STATUS":
                if (t.length < 2) {
                    return new StepResult.NoResponse("malformed STATUS line: " + line);
                }
                try {
                    return new StepResult.Status(Integer.parseInt(t[1]), t.length > 2 ? t[2] : null);
                } catch (NumberFormatException e) {
                    return new StepResult.NoResponse("non-integer STATUS code: " + line);
                }
            case "REFUSED":
                return new StepResult.Refused(t.length > 1 ? line.substring(8).trim() : "");
            default:
                return new StepResult.NoResponse("unexpected response to STEP: " + line);
        }
    }

    @Override
    public String observe() {
        if (!alive()) {
            return null;
        }
        try {
            String line = exchange("OBSERVE", timeouts.requestMs());
            return line.startsWith("FSR") ? line : null;
        } catch (IOException e) {
            // Timeout or death: the readout is unavailable (a timeout also terminated the process).
            return null;
        }
    }

    /** Raw request/response for the conformance kit. Not for learning. */
    public String raw(String request) throws IOException {
        ensureStarted();
        return exchange(request, timeouts.requestMs());
    }

    public boolean alive() {
        return proc != null && proc.isAlive();
    }

    /** How many times {@link #reset()} restarted a process that died under it. */
    public int restarts() {
        return restarts;
    }

    /** Exit code of the last process, for {@code QUIT} checks; -1 if still running or never started. */
    public int exitCode() {
        return proc == null || proc.isAlive() ? -1 : proc.exitValue();
    }

    @Override
    public void close() {
        if (proc == null) {
            return;
        }
        try {
            if (proc.isAlive()) {
                exchange("QUIT", timeouts.shutdownMs());
                proc.waitFor(gracePeriodMs(), TimeUnit.MILLISECONDS);
            }
        } catch (IOException | InterruptedException ignored) {
            // fall through to a forced teardown
        } finally {
            terminate();
        }
    }

    // ------------------------------------------------------------------------------------------

    private void ensureStarted() {
        if (alive()) {
            return;
        }
        terminate(); // reap any dead process / stale executor before restarting
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectError(ProcessBuilder.Redirect.INHERIT); // stderr: diagnostics, never parsed
            proc = pb.start();
            out = new BufferedWriter(new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.US_ASCII));
            in = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.US_ASCII));
            reader = Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "adapter-reader");
                t.setDaemon(true);
                return t;
            });
            handshake();
        } catch (TimeoutSignal e) {
            throw new AdapterException("adapter startup/handshake timed out after " + timeouts.startupMs()
                    + "ms: " + String.join(" ", command), e);
        } catch (IOException e) {
            throw new AdapterException("cannot start adapter: " + String.join(" ", command), e);
        }
    }

    private void handshake() throws IOException {
        String hello = exchange("HELLO", timeouts.startupMs());
        String[] t = hello.split(" ");
        if (t.length != 3 || !"AUTOSDLS".equals(t[0])) {
            throw new AdapterException("bad HELLO response: '" + hello + "'");
        }
        int version;
        try {
            version = Integer.parseInt(t[1]);
        } catch (NumberFormatException e) {
            throw new AdapterException("bad protocol version in HELLO: '" + hello + "'");
        }
        if (version != PROTOCOL_VERSION) {
            throw new AdapterException("adapter speaks protocol " + version + ", this AutoSDLS speaks " + PROTOCOL_VERSION);
        }
        name = t[2];
        if (expectedName != null && !expectedName.equals(name)) {
            throw new AdapterException("adapter.yaml name '" + expectedName + "' but HELLO says '" + name + "'");
        }
        String c = exchange("CAPS", timeouts.startupMs());
        if (!c.startsWith("CAPS")) {
            throw new AdapterException("bad CAPS response: '" + c + "'");
        }
        caps = new LinkedHashSet<>();
        Arrays.stream(c.substring(4).trim().split("\\s+")).filter(s -> !s.isEmpty()).forEach(caps::add);
        caps = Set.copyOf(caps);
    }

    /**
     * One request, one response line, bounded by {@code timeoutMs} ({@code <= 0} = unbounded). On a
     * timeout the interaction is unresponsive: the process (and its container) is torn down and a
     * {@link TimeoutSignal} is thrown so the caller can report timeout distinctly from a dead or
     * malformed adapter.
     */
    private synchronized String exchange(String line, long timeoutMs) throws IOException {
        out.write(line);
        out.write('\n');
        out.flush();
        Future<String> f = reader.submit(in::readLine);
        String resp;
        try {
            resp = timeoutMs > 0 ? f.get(timeoutMs, TimeUnit.MILLISECONDS) : f.get();
        } catch (TimeoutException e) {
            f.cancel(true);
            terminate(); // stream close unblocks the reader thread; container removed if any
            throw new TimeoutSignal("no response to '" + line + "' within " + timeoutMs + "ms");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted awaiting response to '" + line + "'", e);
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable cause = e.getCause();
            throw cause instanceof IOException io ? io : new IOException("read failed for '" + line + "'", cause);
        }
        if (resp == null) {
            throw new IOException("adapter closed stdout after '" + line + "'");
        }
        return resp;
    }

    /** Force the process down and, for a docker-run, remove the container; then reap the executor. */
    private void terminate() {
        if (proc != null && proc.isAlive()) {
            proc.destroyForcibly();
            try {
                proc.waitFor(gracePeriodMs(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        if (containerName != null) {
            dockerRemove(containerName);
        }
        if (reader != null) {
            reader.shutdownNow();
            reader = null;
        }
    }

    private long gracePeriodMs() {
        return timeouts.shutdownMs() > 0 ? timeouts.shutdownMs() : 2000;
    }

    /** Best-effort {@code docker rm -f}, bounded by the cleanup allowance. */
    private void dockerRemove(String cname) {
        try {
            Process rm = new ProcessBuilder("docker", "rm", "-f", cname)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            if (!rm.waitFor(gracePeriodMs(), TimeUnit.MILLISECONDS)) {
                rm.destroyForcibly();
            }
        } catch (IOException e) {
            // docker not on PATH, or already gone — nothing else we can do here.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static boolean isDockerRun(List<String> command) {
        if (command.isEmpty()) {
            return false;
        }
        String exe = Path0.baseName(command.get(0));
        return exe.equals("docker") && command.subList(1, command.size()).contains("run");
    }

    /** Insert {@code --name <cname>} right after the {@code run} token. */
    static List<String> injectName(List<String> command, String cname) {
        List<String> out = new ArrayList<>(command);
        int runAt = out.indexOf("run");
        out.add(runAt + 1, cname);
        out.add(runAt + 1, "--name");
        return out;
    }

    /** Minimal basename without pulling in java.nio for a pure string op. */
    private static final class Path0 {
        static String baseName(String p) {
            int slash = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
            return slash >= 0 ? p.substring(slash + 1) : p;
        }
    }
}
