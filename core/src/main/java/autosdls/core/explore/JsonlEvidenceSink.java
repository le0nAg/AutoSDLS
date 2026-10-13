package autosdls.core.explore;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Streams evidence to {@code <dir>/<name>_executions.jsonl} and {@code <dir>/<name>_counterexamples.jsonl},
 * one JSON object per line, flushed after every record: a run killed mid-write loses at most its
 * last, partial line, which {@link EvidenceReader} skips.
 */
public final class JsonlEvidenceSink implements EvidenceSink {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final Path executions;
    private final Path counterexamples;
    private BufferedWriter executionsOut;
    private BufferedWriter counterexamplesOut;

    public JsonlEvidenceSink(Path dir, String name) {
        this.executions = dir.resolve(name + "_executions.jsonl");
        this.counterexamples = dir.resolve(name + "_counterexamples.jsonl");
    }

    public Path executionsFile() {
        return executions;
    }

    public Path counterexamplesFile() {
        return counterexamples;
    }

    @Override
    public void execution(ProbeObservation observation) {
        executionsOut = write(executionsOut, executions, observation.toJson());
    }

    @Override
    public void counterexample(Map<String, Object> record) {
        counterexamplesOut = write(counterexamplesOut, counterexamples, record);
    }

    private static BufferedWriter write(BufferedWriter out, Path file, Map<String, Object> record) {
        try {
            if (out == null) {
                Files.createDirectories(file.getParent());
                out = Files.newBufferedWriter(file, StandardCharsets.UTF_8, StandardOpenOption.CREATE,
                        StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            }
            out.write(JSON.writeValueAsString(record));
            out.write('\n');
            out.flush();
            return out;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public void close() {
        try {
            if (executionsOut != null) executionsOut.close();
            if (counterexamplesOut != null) counterexamplesOut.close();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
