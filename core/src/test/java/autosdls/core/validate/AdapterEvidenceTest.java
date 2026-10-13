package autosdls.core.validate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.adapter.Adapter;
import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.AdapterSUL;
import autosdls.adapter.StepResult;
import autosdls.core.config.RunConfig;
import de.learnlib.sul.SUL;

/** Raw adapter responses: streamed per execution, and raw variation inside one output class is diagnostic only. */
class AdapterEvidenceTest {

    @TempDir
    Path tmp;

    /** Answers {@code OK} to everything, with raw status 0 or 2 alternating per step (both map to OK). */
    static final class TwoCodeAdapter implements Adapter {
        int steps;

        @Override public String name() { return "sim"; }
        @Override public Set<String> capabilities() { return Set.of("a", "p"); }
        @Override public void reset() {}
        @Override public StepResult step(String symbol) { return new StepResult.Status(steps++ % 2 == 0 ? 0 : 2, null); }
        @Override public String observe() { return null; }
        @Override public void close() {}
    }

    @Test
    void rawVariationIsDiagnosticAndTheTraceIsLinkedToExecutions() throws IOException {
        Path adapterDir = tmp.resolve("adapter");
        Files.createDirectories(adapterDir);
        Files.writeString(adapterDir.resolve(AdapterDescriptor.FILE_NAME), """
                name: sim
                protocol: 1
                command: ["true"]
                outputs:
                  OK: [0, 2]
                  ERR: [1]
                default: ERROR
                observe: none
                """);
        AdapterDescriptor d = AdapterDescriptor.load(adapterDir);
        ValidationScope scope = Models.frozen(tmp.resolve("run"), "m", Models.mealy(List.of("a", "p"), 1),
                Map.of("adapter_outputs", Map.of("0", "OK", "2", "OK", "1", "ERR")));
        assertEquals(List.of(), scope.incompatibilities(d.name(), d.codeToOutput(), d.defaultOutput(), Set.of("a", "p")));
        SulFactory f = () -> {
            AdapterSUL sul = new AdapterSUL(new TwoCodeAdapter(), d);
            return new SulFactory.Session() {
                @Override public SUL<String, String> sul() { return sul; }
                @Override public autosdls.adapter.TraceLog traceLog() { return sul.traceLog(); }
            };
        };
        RunConfig.Validation v = Models.settings();
        ValidationRun.Result r = ValidationRun.run(f, scope, v, 7, Map.of(), ValidationRun.Options.none(), tmp.resolve("out"),
                new PrintStream(PrintStream.nullOutputStream()));
        assertEquals(ValidationOutcome.AGREES_WITHIN_SCOPE, r.outcome(), String.valueOf(r.reasons()));
        List<?> raw = (List<?>) r.json().get("raw_variation");
        assertEquals(2, raw.size(), String.valueOf(raw));

        List<String> trace = Files.readAllLines(tmp.resolve("out/validation_trace.log"));
        assertTrue(trace.getFirst().startsWith("# execution_id"));
        assertTrue(trace.get(1).matches("(b\\d+-)?e\\d{5} #\\d+ .*"), trace.get(1));

        // policy inconclusive: the same evidence now blocks acceptance
        v.rawVariation = "inconclusive";
        ValidationRun.Result strict = ValidationRun.run(f, scope, v, 7, Map.of(), ValidationRun.Options.none(), tmp.resolve("out2"),
                new PrintStream(PrintStream.nullOutputStream()));
        assertEquals(ValidationOutcome.INCONCLUSIVE, strict.outcome());
    }
}
