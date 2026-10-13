package autosdls.core.property;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import net.automatalib.word.Word;

/**
 * The passive checker ({@code autosdls monitor}): the property catalogue stepped over a recorded
 * trace, no learner and no SUT. Every applicable monitor is a {@link MonitorDfa} instance reset
 * to its initial state at each recorded query (the adapter's {@code RESET}, which the trace marks
 * with a new {@code #<n>}) and stepped on each {@code (input, output)} pair with the normative
 * {@link MonitorDfa#step} semantics — the same engine and the same two-pass order as
 * {@link PropertyChecker}, so a verdict here and a verdict on the learned model can only differ in
 * what the trace happens to exercise. The first query on which a monitor reaches {@code BAD} is its
 * witness; being a recorded observation of the implementation it is a confirmed finding.
 * <p>
 * {@code HOLDS} on a trace means "not violated on this trace": a bounded statement about the
 * recording, not about the implementation.
 */
public final class TraceMonitor {

    /** One recorded query: the {@code (input, output)} pairs between two resets. */
    public record Query(long index, List<String> inputs, List<String> outputs) {}

    /** The parsed trace and what the monitors are run over. */
    public record Trace(List<Query> queries, List<String> inputs, Set<String> outputs, int steps) {}

    /** A verdict record of one monitor over the trace: how many queries tripped it and the first witness. */
    public record Tripped(String monitor, int queries, long firstQuery, int atStep) {}

    public record Result(Trace trace, CheckReport report, Map<String, Tripped> tripped) {}

    private TraceMonitor() {}

    /**
     * Parses a {@code _trace.log} ({@link autosdls.adapter.TraceLog.Entry#toString}):
     * {@code #<n> <abstract in> -> <wire> => <concrete out> -> <abstract out>}. The abstract input is
     * everything up to the first {@code " -> "} (it may contain spaces: {@code REKEY_SA(SPI_1, KEY_A)}),
     * the abstract output the last {@code " -> "} token. Lines that do not start with {@code #} are skipped.
     */
    public static Trace parse(Path file) throws IOException {
        return parse(Files.readAllLines(file));
    }

    public static Trace parse(List<String> lines) {
        List<Query> queries = new ArrayList<>();
        Set<String> inputs = new TreeSet<>();
        Set<String> outputs = new TreeSet<>();
        long current = -1;
        List<String> ins = null, outs = null;
        int steps = 0;
        for (String raw : lines) {
            String line = raw.strip();
            if (!line.startsWith("#")) {
                continue;
            }
            int sp = line.indexOf(' ');
            if (sp < 0) continue;
            long index;
            try {
                index = Long.parseLong(line.substring(1, sp));
            } catch (NumberFormatException e) {
                continue;
            }
            String rest = line.substring(sp + 1);
            int arrow = rest.indexOf(" -> ");
            int last = rest.lastIndexOf(" -> ");
            if (arrow < 0 || last < 0) {
                throw new IllegalArgumentException("not a trace line: " + raw);
            }
            String in = rest.substring(0, arrow).strip();
            String out = rest.substring(last + 4).strip();
            if (index != current) {
                if (ins != null) {
                    queries.add(new Query(current, List.copyOf(ins), List.copyOf(outs)));
                }
                current = index;
                ins = new ArrayList<>();
                outs = new ArrayList<>();
            }
            ins.add(in);
            outs.add(out);
            inputs.add(in);
            outputs.add(out);
            steps++;
        }
        if (ins != null) {
            queries.add(new Query(current, List.copyOf(ins), List.copyOf(outs)));
        }
        return new Trace(List.copyOf(queries), List.copyOf(inputs), PropertyChecker.withSinks(outputs), steps);
    }

    /**
     * @param catalogue        the monitors
     * @param initialOverrides adapter-declared initial state per {@code machine} (as {@code check})
     */
    public static Result check(Trace trace, Collection<PropertySpec> catalogue, Map<String, String> initialOverrides) {
        CheckReport report = new CheckReport();
        Map<String, Tripped> tripped = new LinkedHashMap<>();
        List<PropertySpec> ordered = PropertyCatalogue.twoPassOrder(catalogue);
        Set<String> violated = new HashSet<>();
        for (int pass = 1; pass <= 2; pass++) {
            for (PropertySpec spec : ordered) {
                if ((pass == 1) == spec.isEffectVariant()) {
                    continue;
                }
                if (!spec.applicable(trace.inputs())) {
                    report.put(spec.monitorName(), Verdict.NOT_APPLICABLE, List.of());
                    continue;
                }
                MonitorDfa dfa = MonitorDfa.compile(spec, initialOverrides.get(spec.machine()), violated, trace.inputs(), trace.outputs());
                Finding first = null;
                int count = 0;
                long firstQuery = -1;
                int atStep = -1;
                for (Query q : trace.queries()) {
                    String state = dfa.initial();
                    for (int k = 0; k < q.inputs().size(); k++) {
                        MonitorDfa.Step s = dfa.step(state, q.inputs().get(k), q.outputs().get(k));
                        state = s.to();
                        if (MonitorDfa.isBad(state)) {
                            count++;
                            if (first == null) {
                                ProductSearch.Witness w = new ProductSearch.Witness(Word.fromList(q.inputs().subList(0, k + 1)),
                                        Word.fromList(q.outputs().subList(0, k + 1)), s.fired());
                                first = Finding.of(spec, w, false).observed();
                                firstQuery = q.index();
                                atStep = k + 1;
                            }
                            break;
                        }
                        if (MonitorDfa.isAbsorbing(state)) {
                            break;
                        }
                    }
                }
                if (first == null) {
                    report.put(spec.monitorName(), Verdict.HOLDS, List.of());
                } else {
                    report.put(spec.monitorName(), Verdict.VIOLATED, List.of(first));
                    tripped.put(spec.monitorName(), new Tripped(spec.monitorName(), count, firstQuery, atStep));
                }
            }
            violated = new HashSet<>(report.violated());
        }
        return new Result(trace, report, Map.copyOf(tripped));
    }
}
