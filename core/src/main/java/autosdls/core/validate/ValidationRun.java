package autosdls.core.validate;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import autosdls.core.config.RunConfig;
import autosdls.core.explore.EvidenceReader;
import autosdls.core.explore.JsonlEvidenceSink;
import autosdls.core.explore.ProbeExecutor;
import autosdls.core.report.RunIdentity;

/**
 * Independent validation of a frozen model (notes/improvements.md item 5): reset preflight, then
 * the declared suite families, every execution fresh and uncached, under one symbol budget. The
 * model file is read, hashed and never written; nothing is written into the learning run's own
 * files. Writes into a new directory:
 * <pre>
 *   validation_manifest.json          scope, identity, resolved settings, seeds (atomic; rewritten at the end)
 *   validation_executions.jsonl       every execution (preflight, suite, confirmations), streamed
 *   validation_counterexamples.jsonl  every confirmation record, reproduced or not
 *   validation_trace.log              raw adapter steps tagged with their execution id (adapters only)
 *   validation.json                   outcome, reasons, families, preflight, witness, costs
 *   validation_report.md
 * </pre>
 */
public final class ValidationRun {

    public static final int SCHEMA_VERSION = 1;
    static final String NAME = "validation";
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    public record Result(ValidationOutcome outcome, List<String> reasons, Map<String, Object> json, Path outDir) {
        /** 0 agreement within scope, 1 disagreement, 3 inconclusive (2 stays the CLI's usage/adapter error). */
        public int exitCode() {
            return switch (outcome) {
                case AGREES_WITHIN_SCOPE -> 0;
                case DISAGREEMENT -> 1;
                default -> 3;
            };
        }
    }

    /** Optional inputs of a session. */
    public record Options(Map<Integer, String> dispositions, List<List<String>> regression) {
        public static Options none() {
            return new Options(Map.of(), List.of());
        }
    }

    private ValidationRun() {}

    public static Result run(SulFactory factory, ValidationScope scope, RunConfig.Validation v, long seed,
                             Map<String, Object> identity, Options options, Path out, PrintStream log) throws IOException {
        v.validate();
        prepare(out, scope);
        Set<String> alphabet = new TreeSet<>(scope.inputs());
        for (List<String> h : v.preflightHistories) requireIn(alphabet, h, "validation.preflight.histories");
        for (List<String> w : options.regression()) requireIn(alphabet, w, "regression word");

        Instant started = Instant.now();
        long t0 = System.nanoTime();
        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("schema_version", SCHEMA_VERSION);
        manifest.put("kind", "validation");
        manifest.put("status", "running");
        manifest.put("started", started.toString());
        manifest.put("scope", scope.toJson());
        manifest.put("identity", identity);
        manifest.put("settings", v.describe());
        manifest.put("seed", seed);
        manifest.put("family_seeds", Map.of("random", seed ^ 0x52414E444F4DL, "structured", seed));
        manifest.put("model_id", SuiteFamily.MODEL);
        writeAtomically(out.resolve(NAME + "_manifest.json"), manifest);

        JsonlEvidenceSink jsonl = new JsonlEvidenceSink(out, NAME);
        ResetPreflight.Result preflight;
        SuiteRunner.Result suite;
        Map<String, Object> costs = new LinkedHashMap<>();
        List<Map<String, Object>> rawVariation;
        Map<String, Long> byPurpose;
        Map<String, Object> overlap;
        int restarts;
        try (EvidenceRecorder recorder = new EvidenceRecorder(jsonl, scope.mealy(), out.resolve(NAME + "_trace.log"));
             SulFactory.Session main = factory.open()) {
            int restarts0 = main.restarts();
            ProbeExecutor exec = new ProbeExecutor(main.sul(), recorder.sink(main.traceLog()), log);
            try {
                preflight = ResetPreflight.run(main, exec, factory, recorder, scope.mealy(), scope.inputs(), v, log);
            } catch (RuntimeException e) {
                preflight = new ResetPreflight.Result(ResetPreflight.Status.INCOMPLETE,
                        List.of("preflight interrupted: " + e.getMessage()), List.of(), null, exec.symbols(), exec.resets(), 0);
            }
            List<SuiteFamily> families = new ArrayList<>();
            for (String f : v.families) {
                families.add(switch (f) {
                    case "random" -> SuiteFamily.random(scope.inputs(), v.randomWords, v.randomMinLength, v.randomMaxLength, seed);
                    case "generic" -> SuiteFamily.generic(scope.inputs(), v.genericMaxDepth);
                    case "structured" -> SuiteFamily.structured(scope.mealy(), scope.inputs(), v.structured, seed);
                    default -> throw new IllegalArgumentException("unknown validation family " + f);
                });
            }
            if (!options.regression().isEmpty()) families.add(SuiteFamily.regression(options.regression()));
            long budget = Math.max(0, v.totalSymbols - preflight.symbols());
            suite = new SuiteRunner(exec, recorder, scope.mealy(), v, log).run(families, budget, preflight.resets(), t0);
            restarts = main.restarts() - restarts0;
            rawVariation = recorder.rawVariation();
            byPurpose = recorder.executionsByPurpose();
            costs.put("symbols_total", preflight.symbols() + suite.symbols());
            costs.put("symbols_preflight", preflight.symbols());
            costs.put("symbols_suite", suite.symbols());
            costs.put("physical_symbols", recorder.physicalSymbols());
            costs.put("virtual_symbols_after_sink", recorder.virtualSymbols());
            costs.put("resets", preflight.resets() + suite.resets());
            costs.put("harness_restarts", restarts);
            costs.put("executions", byPurpose);
            overlap = overlap(scope, recorder.validationWords());
        } catch (RuntimeException e) {
            manifest.put("status", "failed: " + e.getMessage());
            manifest.put("ended", Instant.now().toString());
            writeAtomically(out.resolve(NAME + "_manifest.json"), manifest);
            throw e;
        }
        costs.put("seconds", (System.nanoTime() - t0) / 1e9);

        boolean unchanged = scope.modelHash().equals(RunIdentity.sha256OrUnknown(scope.model()));
        List<Map<String, Object>> prior = new ArrayList<>();
        int undisposed = 0;
        for (int i = 0; i < scope.priorUnresolved().size(); i++) {
            Map<String, Object> p = new LinkedHashMap<>(scope.priorUnresolved().get(i));
            p.put("item", i);
            String d = options.dispositions().get(i);
            p.put("disposition", d);
            if (d == null || d.isBlank()) undisposed++;
            prior.add(p);
        }
        List<String> idChanges = scope.identityDifferences(identity);
        Set<String> heldOut = new HashSet<>(v.requiredFamilies());
        ValidationOutcome.Decision decision = ValidationOutcome.decide(scope.contextProblems(), idChanges, preflight.status(),
                suite.statuses(), heldOut, suite.witness() != null, suite.unresolved().size(), undisposed,
                !rawVariation.isEmpty() && "inconclusive".equals(v.rawVariation), unchanged);

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("schema_version", SCHEMA_VERSION);
        doc.put("outcome", decision.outcome().name());
        doc.put("reasons", decision.reasons());
        doc.put("context_status", scope.hasContext() ? "OK" : "INSUFFICIENT");
        doc.put("identity_changes", idChanges);
        doc.put("preflight_status", preflight.status().name());
        Map<String, Object> completion = new LinkedHashMap<>();
        suite.statuses().forEach((f, s) -> completion.put(f, s == null ? null : s.name()));
        doc.put("family_status", completion);
        doc.put("required_families", v.requiredFamilies());
        doc.put("stop_reason", suite.stopReason());
        doc.put("witness", suite.witness() == null ? null : suite.witness().toJson());
        doc.put("unresolved", suite.unresolved());
        doc.put("prior_unresolved", prior);
        doc.put("raw_variation", rawVariation);
        doc.put("overlap_with_learning", overlap);
        doc.put("costs", costs);
        doc.put("model_unchanged", unchanged);
        doc.put("scope", scope.toJson());
        doc.put("families", suite.familiesJson());
        doc.put("preflight", preflight.toJson());
        doc.put("qualification", "Agreement is finite evidence within the declared suite, bounds and recorded context: "
                + "not model equivalence, not a W/Wp completeness guarantee, not a security verdict. A reproduced "
                + "mismatch is an observation under this context, not by itself a specification violation.");
        writeAtomically(out.resolve(NAME + ".json"), doc);

        manifest.put("status", "completed");
        manifest.put("ended", Instant.now().toString());
        manifest.put("outcome", decision.outcome().name());
        manifest.put("evidence", Map.of("executions", jsonl.executionsFile().getFileName().toString(),
                "counterexamples", jsonl.counterexamplesFile().getFileName().toString(),
                "trace", NAME + "_trace.log"));
        writeAtomically(out.resolve(NAME + "_manifest.json"), manifest);
        ValidationReport.write(out.resolve(NAME + "_report.md"), doc, manifest);
        log.println("[validate] " + decision.outcome() + (decision.reasons().isEmpty() ? "" : ": " + String.join("; ", decision.reasons())));
        return new Result(decision.outcome(), decision.reasons(), doc, out);
    }

    /** The output directory must be new or empty and must not be the learning run's own directory. */
    static void prepare(Path out, ValidationScope scope) throws IOException {
        Path runDir = scope.model().toAbsolutePath().getParent();
        if (runDir != null && out.toAbsolutePath().normalize().equals(runDir.normalize())) {
            throw new IllegalArgumentException("refusing to write validation output into the learning run directory " + runDir);
        }
        if (Files.exists(out)) {
            try (var s = Files.list(out)) {
                if (s.findAny().isPresent()) throw new IllegalArgumentException("output directory " + out + " is not empty");
            }
        }
        Files.createDirectories(out);
    }

    private static void requireIn(Set<String> alphabet, List<String> word, String what) {
        List<String> foreign = word.stream().filter(s -> !alphabet.contains(s)).toList();
        if (!foreign.isEmpty()) {
            throw new IllegalArgumentException(what + " " + word + " uses inputs outside the model's alphabet " + foreign
                    + "; rejected as a whole (stripping symbols would change its meaning)");
        }
    }

    static void writeAtomically(Path file, Object doc) throws IOException {
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        JSON.writeValue(tmp.toFile(), doc);
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private static final int MAX_LEARNING_PREFIXES = 2_000_000;

    /**
     * How many validation words the learning run had already executed (as a query or a query
     * prefix), from its exploration evidence and trace log; {@code "unknown"} when neither exists.
     */
    static Map<String, Object> overlap(ValidationScope scope, Set<List<String>> words) {
        Map<String, Object> m = new LinkedHashMap<>();
        Path dir = scope.model().toAbsolutePath().getParent();
        if (dir == null) {
            m.put("status", RunIdentity.UNKNOWN);
            return m;
        }
        Path exploration = dir.resolve("exploration").resolve(scope.stem() + "_executions.jsonl");
        Path trace = dir.resolve(scope.stem() + "_trace.log");
        Set<List<String>> learned = new HashSet<>();
        List<String> sources = new ArrayList<>();
        boolean partial = false;
        try {
            if (Files.exists(exploration)) {
                sources.add(exploration.toString());
                for (Map<String, Object> r : EvidenceReader.read(exploration).records()) {
                    if (r.get("executed_inputs") instanceof List<?> l) {
                        partial |= !addPrefixes(learned, l.stream().map(String::valueOf).toList());
                    }
                }
            }
            if (Files.exists(trace)) {
                sources.add(trace.toString());
                try (BufferedReader in = Files.newBufferedReader(trace, StandardCharsets.UTF_8)) {
                    String q = null;
                    List<String> word = new ArrayList<>();
                    String line;
                    while ((line = in.readLine()) != null) {
                        if (!line.startsWith("#")) continue;
                        int sp = line.indexOf(' ');
                        int arrow = line.indexOf(" -> ", sp + 1);
                        if (sp < 0 || arrow < 0) continue;
                        String id = line.substring(0, sp);
                        if (!id.equals(q)) {
                            if (!word.isEmpty()) partial |= !addPrefixes(learned, word);
                            word = new ArrayList<>();
                            q = id;
                        }
                        word.add(line.substring(sp + 1, arrow));
                    }
                    if (!word.isEmpty()) partial |= !addPrefixes(learned, word);
                }
            }
        } catch (IOException e) {
            m.put("status", RunIdentity.UNKNOWN);
            m.put("error", e.getMessage());
            return m;
        }
        if (sources.isEmpty()) {
            m.put("status", RunIdentity.UNKNOWN);
            m.put("detail", "no learning traces next to the model");
            return m;
        }
        long seen = words.stream().filter(learned::contains).count();
        m.put("status", partial ? "partial" : "complete");
        m.put("sources", sources);
        m.put("validation_words", words.size());
        m.put("seen_in_learning", seen);
        return m;
    }

    private static boolean addPrefixes(Set<List<String>> into, List<String> word) {
        for (int k = 1; k <= word.size(); k++) {
            if (into.size() >= MAX_LEARNING_PREFIXES) return false;
            into.add(List.copyOf(word.subList(0, k)));
        }
        return true;
    }
}
