package autosdls.core.discover;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.fasterxml.jackson.databind.ObjectMapper;
import autosdls.core.explore.EvidenceSink;
import autosdls.core.explore.ProbeObservation;
import autosdls.core.validate.SulFactory;

final class DiscoveryEvidence implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final Path directory;
    private final Map<String, BufferedWriter> writers = new LinkedHashMap<>();
    long executions;
    long physical;
    long virtual;

    DiscoveryEvidence(Path directory) throws IOException {
        this.directory = directory;
        Files.createDirectories(directory);
        try (var files = Files.list(directory)) {
            if (files.findAny().isPresent()) throw new IllegalArgumentException("discovery requires an empty output directory: " + directory);
        }
        for (String name : List.of("corpus", "candidates", "executions", "findings", "trace")) {
            String file = "discovery_" + name + (name.equals("trace") ? ".log" : ".jsonl");
            writers.put(name, Files.newBufferedWriter(directory.resolve(file), StandardOpenOption.CREATE_NEW));
        }
    }

    void json(String name, Object value) {
        try {
            var writer = writers.get(name);
            writer.write(JSON.writeValueAsString(value));
            writer.newLine();
            writer.flush();
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    void snapshot(String name, Object value) throws IOException {
        JSON.writerWithDefaultPrettyPrinter().writeValue(directory.resolve(name).toFile(), value);
    }

    EvidenceSink sink(SulFactory.Session session, DiscoveryCorpus.Entry candidate, List<Map<String, Object>> readouts) {
        return new EvidenceSink() {
            public void counterexample(Map<String, Object> record) { json("findings", record); }
            public void execution(ProbeObservation o) {
                executions++;
                int phys = o.sinkFrom() < 0 ? o.executed().size() : o.sinkFrom() + 1;
                physical += phys;
                virtual += o.executed().size() - phys;
                var record = new LinkedHashMap<>(o.toJson());
                record.put("candidate_id", candidate.id());
                record.put("physical_symbols", phys);
                record.put("virtual_symbols", o.executed().size() - phys);
                record.put("readouts", readouts);
                record.put("prediction_available", false);
                json("executions", record);
                if (session.traceLog() == null) return;
                try {
                    var writer = writers.get("trace");
                    writer.write("# execution_id=" + o.id() + " candidate_id=" + candidate.id()
                            + " (commands are symbolic, not frame bytes)\n");
                    for (var entry : session.traceLog().entries()) writer.write(o.id() + " " + entry + "\n");
                    writer.flush();
                    session.traceLog().clear();
                } catch (IOException e) { throw new UncheckedIOException(e); }
            }
        };
    }

    public void close() throws IOException {
        IOException failure = null;
        for (var writer : writers.values()) {
            try { writer.close(); } catch (IOException e) { failure = e; }
        }
        if (failure != null) throw failure;
    }
}
