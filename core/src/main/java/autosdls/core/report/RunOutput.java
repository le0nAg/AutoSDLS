package autosdls.core.report;

import java.io.IOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.adapter.TraceLog;
import autosdls.core.property.Finding;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.serialization.dot.GraphDOT;

/**
 * Everything crossing a component boundary is a file (architecture.md §4.3). A learned model
 * ships with its statistics, its configuration and its adapter mapping — never alone.
 */
public final class RunOutput {

    private RunOutput() {}

    public static void write(Path outDir, String name, MealyMachine<?, String, ?, String> model,
                             Alphabet<String> alphabet, Map<String, Object> stats, TraceLog log) throws IOException {
        write(outDir, name, model, alphabet, stats, log, null);
    }

    /**
     * @param log      the adapter trace, or {@code null} (no {@code _trace.log})
     * @param findings the property findings, or {@code null} when no check ran (no {@code _findings.json})
     */
    public static void write(Path outDir, String name, MealyMachine<?, String, ?, String> model,
                             Alphabet<String> alphabet, Map<String, Object> stats, TraceLog log,
                             List<Finding> findings) throws IOException {
        Files.createDirectories(outDir);
        try (Writer w = Files.newBufferedWriter(outDir.resolve(name + ".dot"))) {
            GraphDOT.write(model, alphabet, w);
        }
        writeAut(model, alphabet, outDir.resolve(name + ".aut"));
        ObjectMapper om = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        om.writeValue(outDir.resolve(name + "_info.json").toFile(), stats);
        Path tracePath = outDir.resolve(name + "_trace.log").toAbsolutePath().normalize();
        if (log != null && tracePath.equals(log.streamTarget())) {
            log.close();                                   // already on disk, entry by entry
        } else if (log != null) {
            try (Writer w = Files.newBufferedWriter(tracePath)) {
                for (TraceLog.Entry e : log.entries()) {
                    w.write(e.toString());
                    w.write('\n');
                }
            }
        }
        if (findings != null) {
            om.writeValue(outDir.resolve(name + "_findings.json").toFile(), findings);
        }
        System.out.println("Learned model written to " + outDir.resolve(name + ".dot"));
        System.out.println("LTS (Aldebaran .aut) written to " + outDir.resolve(name + ".aut"));
        System.out.println("Learning statistics written to " + outDir.resolve(name + "_info.json"));
        if (findings != null) {
            System.out.println("Property findings written to " + outDir.resolve(name + "_findings.json")
                    + " (" + findings.size() + ")");
        }
    }

    private static <S, T> void writeAut(MealyMachine<S, String, T, String> model,
                                        Alphabet<String> alphabet, Path out) throws IOException {
        AutWriter.write(model, alphabet, out);
    }
}
