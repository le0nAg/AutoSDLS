package autosdls.core.report;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

import autosdls.adapter.AdapterDescriptor;

/**
 * What a run executed against: adapter, harness command and policy environment, CAPS, alphabet
 * file hash, repository revision and — for a {@code docker run} command — the image id. Every
 * field that cannot be determined is the string {@code "unknown"}; a mutable image tag is
 * recorded as {@code image_ref}, never as the identity.
 */
public final class RunIdentity {

    public static final String UNKNOWN = "unknown";

    /** {@code docker run} options that take a separate value. */
    private static final Set<String> DOCKER_VALUE_OPTIONS = Set.of("-e", "--env", "-v", "--volume", "-w", "--workdir",
            "-u", "--user", "-p", "--publish", "--name", "--network", "--entrypoint", "--platform", "--mount", "-m",
            "--memory", "--env-file", "-l", "--label", "--cpus", "--ulimit", "--cap-add", "--cap-drop", "--security-opt",
            "-h", "--hostname", "--tmpfs", "--add-host");

    private RunIdentity() {}

    /**
     * @param caps     the CAPS the adapter announced, or {@code null}
     * @param dropped  selected inputs CAPS did not cover, or {@code null}
     * @param alphabet the alphabet file the inputs came from, or {@code null}
     */
    public static Map<String, Object> of(AdapterDescriptor d, Set<String> caps, List<String> dropped, Path alphabet) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("schema_version", 1);
        m.put("adapter", d.name());
        m.put("adapter_dir", d.dir() == null ? UNKNOWN : d.dir().toAbsolutePath().normalize().toString());
        m.put("protocol", d.protocol());
        m.put("command", d.command());
        m.put("timeouts_ms", Map.of("startup", d.timeouts().startupMs(), "request", d.timeouts().requestMs(),
                "shutdown", d.timeouts().shutdownMs()));
        Map<String, String> env = new TreeMap<>();
        System.getenv().forEach((k, v) -> {
            if (k.startsWith("AUTOSDLS_")) env.put(k, v);
        });
        m.put("policy_env", env);
        m.put("caps", caps == null ? UNKNOWN : new TreeSet<>(caps));
        if (dropped != null) m.put("dropped_inputs", dropped);
        m.put("alphabet_file", alphabet == null ? UNKNOWN : alphabet.toString());
        m.put("alphabet_sha256", alphabet == null ? UNKNOWN : sha256OrUnknown(alphabet));
        m.putAll(git(Path.of("")));
        String image = dockerImage(d.command());
        if (image != null) {
            m.put("image_ref", image);
            m.put("image_id", run(List.of("docker", "image", "inspect", "--format", "{{.Id}}", image)));
        } else {
            m.put("image_id", UNKNOWN);
        }
        return m;
    }

    /** The image of a {@code docker run} command, or {@code null} for any other command. */
    public static String dockerImage(List<String> command) {
        if (command.isEmpty() || !Path.of(command.getFirst()).getFileName().toString().equals("docker")) return null;
        int i = command.indexOf("run");
        if (i < 0) return null;
        for (i = i + 1; i < command.size(); i++) {
            String a = command.get(i);
            if (!a.startsWith("-")) return a;
            if (!a.contains("=") && DOCKER_VALUE_OPTIONS.contains(a)) i++;
        }
        return null;
    }

    private static Map<String, Object> git(Path dir) {
        Map<String, Object> m = new LinkedHashMap<>();
        String rev = run(List.of("git", "-C", dir.toAbsolutePath().toString(), "rev-parse", "HEAD"));
        m.put("git_revision", rev);
        if (UNKNOWN.equals(rev)) {
            m.put("git_dirty", UNKNOWN);
        } else {
            String status = run(List.of("git", "-C", dir.toAbsolutePath().toString(), "status", "--porcelain", "-uno"));
            m.put("git_dirty", UNKNOWN.equals(status) ? UNKNOWN : !status.isEmpty());
        }
        return m;
    }

    /** First line of the command's output, {@code ""} for no output, {@code "unknown"} on any failure. */
    private static String run(List<String> cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(false).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            byte[] out;
            try (InputStream in = p.getInputStream()) {
                out = in.readAllBytes();
            }
            if (!p.waitFor(10, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return UNKNOWN;
            }
            if (p.exitValue() != 0) return UNKNOWN;
            String s = new String(out, StandardCharsets.UTF_8).strip();
            int nl = s.indexOf('\n');
            return nl < 0 ? s : s.substring(0, nl);
        } catch (IOException e) {
            return UNKNOWN;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return UNKNOWN;
        }
    }

    public static String sha256(Path file) throws IOException {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256OrUnknown(Path file) {
        try {
            return sha256(file);
        } catch (IOException e) {
            return UNKNOWN;
        }
    }

    /** Fields of {@code a} and {@code b} that identify the SUT build and differ, ignoring unknown values. */
    public static List<String> buildDifferences(Map<?, ?> a, Map<?, ?> b) {
        List<String> out = new ArrayList<>();
        for (String k : List.of("image_id", "command", "policy_env", "protocol")) {
            Object x = a.get(k);
            Object y = b.get(k);
            if (x == null || y == null || UNKNOWN.equals(x) || UNKNOWN.equals(y)) continue;
            if (!String.valueOf(x).equals(String.valueOf(y))) out.add(k + ": " + x + " -> " + y);
        }
        return out;
    }
}
