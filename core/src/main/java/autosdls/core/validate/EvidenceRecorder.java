package autosdls.core.validate;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import autosdls.adapter.TraceLog;
import autosdls.core.explore.EvidenceSink;
import autosdls.core.explore.ProbeObservation;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * Sits between the executors and the evidence sink. Per execution it streams the session's raw
 * adapter steps to {@code validation_trace.log} tagged with the execution id (then clears the
 * in-memory log, so a long session does not accumulate it), collects raw status variation inside
 * one abstract output, and keeps the costs and the executed words the report needs.
 */
final class EvidenceRecorder implements AutoCloseable {

    static final String TRACE_HEADER = "# execution_id  #query  abstract_in -> wire_symbol => raw_response -> abstract_out"
            + "  (wire_symbol is the symbolic command sent to the harness, not frame bytes)";

    private final EvidenceSink delegate;
    private final CompactMealy<String, String> model;
    private final Path traceFile;
    private BufferedWriter trace;
    private final Map<String, Set<String>> raw = new TreeMap<>();
    private final Map<String, String> rawAbstract = new TreeMap<>();
    private final Map<String, Long> executionsByPurpose = new TreeMap<>();
    private final Set<List<String>> validationWords = new HashSet<>();
    private long physical;
    private long virtual;

    EvidenceRecorder(EvidenceSink delegate, CompactMealy<String, String> model, Path traceFile) {
        this.delegate = delegate;
        this.model = model;
        this.traceFile = traceFile;
    }

    /** The sink for executions on a session whose raw steps are {@code log} ({@code null}: none recorded). */
    EvidenceSink sink(TraceLog log) {
        return new EvidenceSink() {
            @Override
            public void execution(ProbeObservation o) {
                record(o, log);
            }

            @Override
            public void counterexample(Map<String, Object> record) {
                delegate.counterexample(record);
            }
        };
    }

    void counterexample(Map<String, Object> record) {
        delegate.counterexample(record);
    }

    private void record(ProbeObservation o, TraceLog log) {
        delegate.execution(o);
        executionsByPurpose.merge(o.purpose(), 1L, Long::sum);
        int phys = o.sinkFrom() < 0 ? o.executed().size() : o.sinkFrom() + 1;
        physical += phys;
        virtual += o.executed().size() - phys;
        if ("validation".equals(o.purpose())) validationWords.add(o.executed());
        if (log == null) return;
        List<TraceLog.Entry> entries = log.entries();
        log.clear();
        writeTrace(o.id(), entries);
        int upTo = Math.min(entries.size(), o.firstMismatch() < 0 ? o.executed().size() : o.firstMismatch());
        upTo = Math.min(upTo, phys);
        Integer cur = model.getInitialState();
        for (int k = 0; k < upTo && cur != null; k++) {
            TraceLog.Entry e = entries.get(k);
            String in = o.executed().get(k);
            if (!in.equals(e.abstractIn())) break; // log and observation out of step: stop attributing
            String key = "s" + cur + " " + in;
            raw.computeIfAbsent(key, x -> new TreeSet<>()).add(status(e.concreteOut()));
            rawAbstract.put(key, e.abstractOut());
            cur = model.getSuccessor(cur, in);
        }
    }

    /** {@code STATUS <code>} without the optional token (tokens may carry counters or nonces). */
    private static String status(String concreteOut) {
        if (concreteOut == null) return "(none)";
        String[] p = concreteOut.split(" ", 3);
        return p.length >= 2 && p[0].equals("STATUS") ? p[0] + " " + p[1] : concreteOut;
    }

    private void writeTrace(String id, List<TraceLog.Entry> entries) {
        if (traceFile == null || entries.isEmpty()) return;
        try {
            if (trace == null) {
                Files.createDirectories(traceFile.toAbsolutePath().getParent());
                trace = Files.newBufferedWriter(traceFile, StandardCharsets.UTF_8);
                trace.write(TRACE_HEADER);
                trace.write('\n');
            }
            for (TraceLog.Entry e : entries) {
                trace.write(id);
                trace.write(' ');
                trace.write(e.toString());
                trace.write('\n');
            }
            trace.flush();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** (model state, input) pairs where more than one raw status was mapped to the same abstract output. */
    List<Map<String, Object>> rawVariation() {
        List<Map<String, Object>> out = new ArrayList<>();
        raw.forEach((k, v) -> {
            if (v.size() > 1) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("transition", k);
                m.put("abstract_output", rawAbstract.get(k));
                m.put("raw_responses", List.copyOf(v));
                out.add(m);
            }
        });
        return out;
    }

    Map<String, Long> executionsByPurpose() { return executionsByPurpose; }
    long physicalSymbols() { return physical; }
    long virtualSymbols() { return virtual; }
    Set<List<String>> validationWords() { return validationWords; }

    @Override
    public void close() {
        try {
            if (trace != null) trace.close();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            try {
                delegate.close();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
