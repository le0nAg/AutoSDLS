package autosdls.core.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.Callable;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.ConformanceKit;
import autosdls.adapter.ResetObservationCheck;
import autosdls.core.alphabet.AlphabetLoader;
import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import autosdls.core.property.CheckReport;
import autosdls.core.property.PropertyCatalogue;
import autosdls.core.property.PropertyChecker;
import autosdls.core.property.PropertySpec;
import autosdls.core.report.ModelIO;
import autosdls.core.stress.RepetitionOracle;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/*
@woland: this is the CLI command interface
*/

@Command(
    name = "autosdls", 
    mixinStandardHelpOptions = true, 
    version = "autosdls 0.1.0",
    description = "Active-automata-learning based testing of CCSDS SDLS/EP implementations.",
    subcommands = {
        AutoSdls.Learn.class,
        AutoSdls.AdapterCheck.class,
        AutoSdls.ResetCheck.class,
        AutoSdls.Compare.class,
        AutoSdls.Lts.class,
        AutoSdls.Ltsmin.class,
        AutoSdls.Stress.class,
        AutoSdls.Check.class, 
        AutoSdls.Report.class,
        AutoSdls.Monitor.class, 
        AutoSdls.Diff.class,
        AutoSdls.Validate.class,
        AutoSdls.Discover.class
        }
    )

public final class AutoSdls implements Callable<Integer> {

    public static void main(String[] args) {
        System.exit(new CommandLine(new AutoSdls()).execute(args));
    }

    @Override
    public Integer call() {
        CommandLine.usage(this, System.out);
        return 0;
    }

    /** @docs Options shared by every subcommand that needs a run configuration. */
    static class ConfigOptions {
        @Option(names = {"-c", "--config"}, description = "run.yaml (default: config/run.yaml if present)")
        Path config;

        @Option(names = "--alphabet", description = "alphabet.yaml or alphabet.json; overrides the config")
        Path alphabet;

        @Option(names = "--batches", split = ",", description = "named batches to learn (union); overrides the config")
        List<String> batches;

        @Option(names = "--learner", description = "ttt|lsharp|adt|kv|lstar; overrides the config")
        String learner;

        @Option(names = "--eq", description = "wmethod|wpmethod|random-wp+wpmethod|random-wp|random-walk; overrides the config")
        String eqOracle;

        @Option(names = "--max-states", description = "state bound for the W/Wp-method; overrides the config")
        Integer maxStates;

        @Option(names = "--repetitions", description = "self-loop repetitions plus continuation probes per hypothesis (0 disables)")
        Integer repetitions;

        @Option(names = "--repeat-measurement", arity = "1", paramLabel = "true|false", description =
                "estimate observed repeatability before learning with 1000 seeded query pairs and a conditional 95% confidence interval (default: false)")
        Boolean repeatMeasurement;

        @Option(names = "--explore", description = "enable the exploration portfolio (config exploration:) ahead of the conformance tester")
        Boolean explore;

        @Option(names = "--explore-budget", description = "exploration symbol budget across all hypotheses (exploration.budget.total_symbols)")
        Long exploreBudget;

        @Option(names = "--seed", description = "random seed; overrides the config")
        Long seed;

        @Option(names = "--schedule", description = "end_only|per_hypothesis|per_query: when the property checker runs (per_query = per_hypothesis + a runtime monitor on every query); overrides the config")
        RunConfig.Schedule schedule;

        @Option(names = "--sound-bbc", description = "sound black-box checking: monitors, readout LTL with lasso validation, then a "
                + "state-equivalence closure of every hypothesis as a diagnostic alongside the state bound — it does not "
                + "replace it and never upgrades a verdict (implies per_hypothesis)")
        Boolean soundBbc;

        @Option(names = "--properties", description = "property catalogue directory; overrides the config")
        Path properties;

        @Option(names = "--stop-on-first", description = "per_hypothesis: stop learning at the first confirmed violation")
        Boolean stopOnFirst;

        RunConfig resolve() throws IOException {
            Path file = config != null ? config : Files.exists(Path.of("config/run.yaml")) ? Path.of("config/run.yaml") : null;
            RunConfig c = file != null ? RunConfig.load(file) : RunConfig.defaults();
            if (alphabet != null) c.alphabet = alphabet;
            if (batches != null) c.batches = batches;
            if (learner != null) c.learner = learner;
            if (eqOracle != null) c.eqOracle = eqOracle;
            if (maxStates != null) c.maxStates = maxStates;
            if (seed != null) c.seed = seed;
            if (repetitions != null) c.repetitions = repetitions;
            if (repeatMeasurement != null) c.repeatMeasurement = repeatMeasurement;
            if (schedule != null) c.schedule = schedule;
            if (soundBbc != null) c.soundBbc = soundBbc;
            if (properties != null) c.properties = properties;
            if (stopOnFirst != null) c.stopOnFirst = stopOnFirst;
            if (explore != null) c.exploration.enabled = explore;
            if (exploreBudget != null) c.exploration.totalSymbols = exploreBudget;
            c.validate();
            return c;
        }
    }

    @Command(name = "learn", description = "Learn a Mealy model of the SUT behind an adapter.")
    static class Learn implements Callable<Integer> {
        @Option(names = {"-a", "--adapter"}, required = true, description = "adapter directory (contains adapter.yaml)")
        Path adapter;

        @Option(names = {"-o", "--out"}, description = "output directory (default: learned-automata/<adapter>/<timestamp>)")
        Path out;

        @Option(names = "--name", description = "model file base name (default: <adapter>_sdls)")
        String name;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            AdapterDescriptor d = AdapterDescriptor.load(adapter);
            Path outDir = out != null ? out : Path.of("learned-automata", d.name(),
                    LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd-MM-yyyy-HH-mm")));
            String modelName = name != null ? name : d.name() + "_sdls";
            LearnRun.Result r = LearnRun.run(adapter, c, outDir, modelName);
            System.out.println("states=" + r.model().size() + " rounds=" + r.stats().get("learning_rounds")
                    + " resets=" + r.stats().get("resets") + " symbols=" + r.stats().get("symbols")
                    + (r.report() == null ? "" : " findings=" + r.findings().size()
                    + " confirmed=" + r.findings().stream().filter(f -> f.confirmedOnSut()).count()));
            return 0;
        }
    }

    @Command(name = "adapter-check", description = "Run the PROTOCOL.md conformance kit against an adapter.")
    static class AdapterCheck implements Callable<Integer> {
        @Parameters(index = "0", description = "adapter directory (contains adapter.yaml)")
        Path adapter;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            AdapterDescriptor d = AdapterDescriptor.load(adapter);
            LearnAlphabet alphabet = AlphabetLoader.load(c.alphabet).select(c.batches);
            try {
                d.validateAgainst(alphabet.outputs());
                System.out.println("PASS adapter.yaml: outputs are all in the alphabet");
            } catch (RuntimeException e) {
                System.out.println("FAIL adapter.yaml : " + e.getMessage());
                return 1;
            }
            List<ConformanceKit.Check> checks = ConformanceKit.run(d, alphabet.inputs());
            checks.forEach(System.out::println);
            boolean ok = ConformanceKit.allPassed(checks);
            System.out.println(ok ? "adapter '" + d.name() + "' is compliant with protocol v" + d.protocol()
                    : "adapter '" + d.name() + "' is NOT compliant");
            return ok ? 0 : 1;
        }
    }

    @Command(name = "reset-check", description = "Validate RESET and OBSERVE against adversarial histories (PROTOCOL.md §4). "
            + "Reset policy is the adapter's own (e.g. AUTOSDLS_RESET); nothing is claimed for histories not exercised.")
    static class ResetCheck implements Callable<Integer> {
        @Parameters(index = "0", description = "adapter directory (contains adapter.yaml)")
        Path adapter;

        @Option(names = "--continuation", split = ";", description =
                "valid symbols replayed after each reset to compare behaviour (';'-separated, no spaces, e.g. "
                + "\"CREATE_SA(SPI_1);REKEY_SA(SPI_1,KEY_A);START_SA(SPI_1)\"); empty = compare the readout only")
        List<String> continuation = List.of();

        @Option(names = "--history", description =
                "an adversarial prefix as ';'-separated symbols; repeat the flag for several histories")
        List<String> historyArgs = List.of();

        @Override
        public Integer call() throws IOException {
            AdapterDescriptor d = AdapterDescriptor.load(adapter);
            List<List<String>> histories = historyArgs.stream()
                    .map(s -> java.util.Arrays.stream(s.split(";")).map(String::trim).filter(x -> !x.isEmpty()).toList())
                    .filter(l -> !l.isEmpty())
                    .toList();
            List<ResetObservationCheck.Check> checks = ResetObservationCheck.run(d::open, continuation, histories);
            checks.forEach(System.out::println);
            boolean ok = ResetObservationCheck.allPassed(checks);
            System.out.println(ok
                    ? "adapter '" + d.name() + "' reset/observation consistent over " + histories.size() + " histories"
                    : "adapter '" + d.name() + "' has reset/observation divergences");
            return ok ? 0 : 1;
        }
    }

    @Command(name = "lts", description = "Write a learned Mealy DOT model as an LTS in Aldebaran .aut format "
            + "(one input/output action per edge, states numbered breadth-first from the initial state). "
            + "Learn runs write this file themselves; this is for existing models.")
    static class Lts implements Callable<Integer> {
        @Parameters(index = "0", description = "learned model (.dot)")
        Path model;

        @Option(names = "--out", description = "output file (default: <model>.aut next to the .dot)")
        Path out;

        @Override
        public Integer call() throws IOException {
            var m = autosdls.core.report.ModelIO.readMealy(model);
            Path o = out != null ? out : model.resolveSibling(replaceExtension(model.getFileName().toString(), ".aut"));
            autosdls.core.report.AutWriter.write(m, m.getInputAlphabet(), o);
            System.out.println("LTS written to " + o + " (" + m.size() + " states)");
            return 0;
        }

        private static String replaceExtension(String name, String ext) {
            int dot = name.lastIndexOf('.');
            return (dot < 0 ? name : name.substring(0, dot)) + ext;
        }
    }

    /* not sure if this will actually even be needed */
    @Command(name = "compare", description = "Test two Mealy DOT models for equivalence (the reproduction gate).")
    static class Compare implements Callable<Integer> {
        @Parameters(index = "0", description = "reference model (.dot)")
        Path reference;

        @Parameters(index = "1", description = "candidate model (.dot)")
        Path candidate;

        @Option(names = "--relabel-by-base-name", description =
                "the reference uses bare names (REKEY_SA); map them onto the candidate's parametrised symbols by base name")
        boolean relabel;

        @Override
        public Integer call() throws IOException {
            var ref = autosdls.core.report.ModelIO.readMealy(reference);
            var cand = autosdls.core.report.ModelIO.readMealy(candidate);
            var inputs = cand.getInputAlphabet();
            var refModel = relabel
                    ? autosdls.core.report.ModelIO.relabelInputs(ref, ref.getInputAlphabet(), autosdls.core.report.ModelIO.byBaseName(inputs))
                    : ref;
            if (!refModel.getInputAlphabet().containsAll(inputs) || !inputs.containsAll(refModel.getInputAlphabet())) {
                System.out.println("DIFFERENT alphabets: reference " + refModel.getInputAlphabet() + " vs candidate " + inputs);
                return 1;
            }
            var sep = autosdls.core.report.ModelIO.separatingWord(refModel, cand, inputs);
            if (sep == null) {
                System.out.println("EQUIVALENT: " + ref.size() + " vs " + cand.size() + " states, no separating word over " + inputs.size() + " inputs");
                return 0;
            }
            System.out.println("DIFFERENT: separating word " + sep);
            System.out.println("  reference: " + refModel.computeOutput(sep));
            System.out.println("  candidate: " + cand.computeOutput(sep));
            return 1;
        }
    }

    @Command(name = "check", description = "Check the property catalogue against a learned model: product + emptiness per monitor, "
            + "plus a per-machine conformance relation against the reference FSM.")
    static class Check implements Callable<Integer> {
        @Parameters(index = "0", description = "learned model (.dot)")
        Path model;

        @Option(names = {"-a", "--adapter"}, description = "adapter directory: its adapter.yaml declares the trackers' initial states")
        Path adapter;

        @Option(names = "--initial", description = "machine=state: tracker start state (repeatable); overrides the adapter and the file default")
        java.util.Map<String, String> initial;

        @Option(names = "--json", description = "also write verdicts and findings as JSON to this file")
        Path json;

        @Option(names = "--reference", paramLabel = "FSM", description = "reference FSM json whose machines are checked "
                + "against the model as a scoped conformance relation (default catalogue/reference-fsm.json when it exists; "
                + "an empty value skips the section). The reference is a partial happy-path model: pairs it does not "
                + "specify are skipped, and a bare input name maps to the first alphabet-file symbol of that base name")
        Path reference = Path.of("catalogue/reference-fsm.json");

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            CompactMealy<String, String> m = ModelIO.readMealy(model);
            List<String> inputs = new java.util.ArrayList<>(m.getInputAlphabet());
            java.util.Set<String> outputs = PropertyChecker.outputsOf(m, inputs);
            java.util.Map<String, String> init = new java.util.LinkedHashMap<>();
            if (adapter != null) {
                init.putAll(AdapterDescriptor.load(adapter).initialStates());
            }
            if (initial != null) {
                init.putAll(initial);
            }
            List<PropertySpec> catalogue = PropertyCatalogue.load(c.properties);
            CheckReport report = PropertyChecker.check(m, inputs, outputs, catalogue, init);
            report.print(System.out);
            java.util.Map<String, Object> doc = new java.util.LinkedHashMap<>();
            doc.put("model", model.toString());
            doc.put("inputs", inputs);
            doc.put("initial", init);
            doc.put("verdicts", report.summary());
            doc.put("findings", report.allFindings());
            boolean violated = report.count(autosdls.core.property.Verdict.VIOLATED) > 0;
            if (reference != null && !reference.toString().isEmpty()) {
                if (!java.nio.file.Files.exists(reference)) {
                    if (!reference.equals(Path.of("catalogue/reference-fsm.json"))) {
                        throw new IOException("reference FSM not found: " + reference);
                    }
                    System.out.println("reference: " + reference + " not found; skipping the conformance section");
                } else {
                    List<autosdls.core.property.ReferenceCheck.Machine> machines =
                            autosdls.core.property.ReferenceCheck.load(reference);
                    List<String> order = java.nio.file.Files.exists(c.alphabet)
                            ? AlphabetLoader.load(c.alphabet).inputs() : List.of();
                    autosdls.core.property.ReferenceCheck.Result conformance =
                            autosdls.core.property.ReferenceCheck.check(reference.toString(), machines,
                                    model.getFileName().toString(), m, inputs, order, init);
                    System.out.println();
                    conformance.print(System.out);
                    doc.put("reference", conformance.toJson());
                    violated |= !conformance.conforms();
                }
            }
            if (json != null) {
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .enable(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT)
                        .writeValue(json.toFile(), doc);
            }
            return violated ? 1 : 0;
        }
    }

    @Command(name = "ltsmin", description = "Cross-check the property catalogue with LTSmin: label the learned states by "
            + "OBSERVE readout (adapter.yaml readout:), model-check each monitor's readout rendering, compare with the tracker verdicts.")
    static class Ltsmin implements Callable<Integer> {
        @Parameters(index = "0", description = "learned model (.dot)")
        Path model;

        @Option(names = {"-a", "--adapter"}, description = "adapter directory: labels the states by replay + OBSERVE (needs readout: in adapter.yaml)")
        Path adapter;

        @Option(names = "--labels", description = "state labels JSON written by a previous run (skips the replay; --adapter then only gives the initial states)")
        Path labelsFile;

        @Option(names = "--save-labels", description = "write the replayed state labels to this JSON file (default: <model>_labels.json)")
        Path saveLabels;

        @Option(names = "--ltsmin-path", description = "directory with etf2lts-mc / ltsmin-convert (default: $LTSMIN_PATH, core/target/ltsmin/v3.0.2/bin, $PATH)")
        String ltsminPath;

        @Option(names = "--no-tracker", description = "skip the DFA checker: LTSmin verdicts only")
        boolean noTracker;

        @Option(names = "--json", description = "also write the comparison as JSON to this file")
        Path json;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            String where = autosdls.core.ltsmin.LtsminCheck.configurePath(ltsminPath);
            if (!autosdls.core.ltsmin.LtsminCheck.installed()) {
                System.err.println("LTSmin not found (etf2lts-mc / ltsmin-convert): pass --ltsmin-path, set $LTSMIN_PATH or put them on $PATH");
                return 2;
            }
            System.err.println("[ltsmin] using LTSmin " + autosdls.core.ltsmin.LtsminCheck.version() + (where == null ? " from $PATH" : " in " + where));
            RunConfig c = cfg.resolve();
            CompactMealy<String, String> m = ModelIO.readMealy(model);
            List<String> inputs = new java.util.ArrayList<>(m.getInputAlphabet());
            AdapterDescriptor d = adapter == null ? null : AdapterDescriptor.load(adapter);
            autosdls.core.ltsmin.StateLabels labels;
            if (labelsFile != null) {
                labels = autosdls.core.ltsmin.StateLabels.read(labelsFile);
            } else if (d != null) {
                labels = autosdls.core.ltsmin.StateLabels.byReplay(m, inputs, d, System.err);
                Path out = saveLabels != null ? saveLabels
                        : model.resolveSibling(model.getFileName().toString().replaceAll("\\.dot$", "") + "_labels.json");
                labels.write(out);
                System.err.println("[ltsmin] " + labels.labels().size() + " states labelled by replay -> " + out);
            } else {
                System.err.println("either --adapter (replay + OBSERVE) or --labels is required");
                return 2;
            }
            List<PropertySpec> catalogue = PropertyCatalogue.load(c.properties);
            java.util.Map<String, List<autosdls.core.ltsmin.LtsminClause>> clauses = autosdls.core.ltsmin.LtsminClause.load(c.properties);
            CheckReport tracker = null;
            if (!noTracker) {
                java.util.Map<String, String> init = d == null ? java.util.Map.of() : d.initialStates();
                tracker = PropertyChecker.check(m, inputs, PropertyChecker.outputsOf(m, inputs), catalogue, init);
            }
            List<autosdls.core.ltsmin.LtsminCheck.Result> results = autosdls.core.ltsmin.LtsminCheck.run(m, inputs, labels, catalogue, clauses, tracker, System.err);
            autosdls.core.ltsmin.LtsminCheck.print(results, System.out);
            if (json != null) {
                java.util.Map<String, Object> doc = new java.util.LinkedHashMap<>();
                doc.put("model", model.toString());
                doc.put("ltsmin_version", autosdls.core.ltsmin.LtsminCheck.version());
                doc.put("initial_labels", new autosdls.core.ltsmin.LtsminRenderer(m, inputs, labels).initialLabels());
                doc.put("results", autosdls.core.ltsmin.LtsminCheck.toJson(results));
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .enable(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT)
                        .writeValue(json.toFile(), doc);
            }
            boolean disagree = results.stream().anyMatch(x -> x.agreement() == autosdls.core.ltsmin.LtsminCheck.Agreement.READOUT_ONLY
                    || x.agreement() == autosdls.core.ltsmin.LtsminCheck.Agreement.TRACKER_ONLY);
            return disagree ? 1 : 0;
        }
    }

    @Command(name = "stress", mixinStandardHelpOptions = true, description = "Self-loop repetition oracle (hidden state / resource leak): replay each learned "
            + "state's access sequence on the SUT, repeat every self-loop input k times, report the first output that departs from the model.")
    static class Stress implements Callable<Integer> {
        @Parameters(index = "0", description = "learned model (.dot)")
        Path model;

        @Option(names = {"-a", "--adapter"}, required = true, description = "adapter directory (contains adapter.yaml)")
        Path adapter;

        @Option(names = "--k", paramLabel = "k|auto", description = "repetitions per self-loop, or 'auto': infer the "
                + "targeted count per self-loop from readout deltas and the adapter's invariants — cycle arithmetic, "
                + "probes each loop only to its first predicted invariant trip (default: ${DEFAULT-VALUE})")
        String k = "64";

        @Option(names = "--inputs", split = ",", description = "only these inputs: a full symbol, a base name (CREATE_SA) or a prefix glob (OTAR*); default all")
        List<String> inputs;

        @Option(names = "--states", description = "all | per-readout-class: stress one representative state per readout label class (default: ${DEFAULT-VALUE})")
        String states = "all";

        @Option(names = "--labels", description = "state labels JSON of a previous ltsmin run; without it, per-readout-class replays through the adapter's readout:")
        Path labelsFile;

        @Option(names = "--json", description = "also write the divergences and counts as JSON to this file")
        Path json;

        @Option(names = "--continuation", split = ";", description =
                "after each self-loop's k repetitions, replay this valid continuation (';'-separated, no spaces) and "
                + "compare it to the model — catches loss of service a constant rejection code hides")
        List<String> continuation = List.of();

        @Override
        public Integer call() throws IOException {
            if (!states.equals("all") && !states.equals("per-readout-class")) {
                System.err.println("--states must be all or per-readout-class");
                return 2;
            }
            boolean auto = k.equalsIgnoreCase("auto");
            int kNum;
            if (auto) {
                kNum = 0;
            } else {
                try {
                    kNum = Integer.parseInt(k);
                } catch (NumberFormatException e) {
                    System.err.println("--k must be a number or 'auto', got: " + k);
                    return 2;
                }
                if (kNum < 1) {
                    System.err.println("--k must be >= 1");
                    return 2;
                }
            }
            CompactMealy<String, String> m = ModelIO.readMealy(model);
            List<String> alphabet = new java.util.ArrayList<>(m.getInputAlphabet());
            AdapterDescriptor d = AdapterDescriptor.load(adapter);

            java.util.function.Predicate<String> inputFilter = inputs == null ? null : inputMatcher(inputs);
            if (inputFilter != null && alphabet.stream().noneMatch(inputFilter)) {
                System.err.println("--inputs " + inputs + " matches none of the model's inputs " + alphabet);
                return 2;
            }

            autosdls.core.ltsmin.StateLabels labels = null;
            if (labelsFile != null) {
                labels = autosdls.core.ltsmin.StateLabels.read(labelsFile);
            } else if (states.equals("per-readout-class")) {
                if (d.readouts().isEmpty()) {
                    System.err.println("--states per-readout-class needs --labels or a readout: block in " + adapter.resolve(AdapterDescriptor.FILE_NAME));
                    return 2;
                }
                labels = autosdls.core.ltsmin.StateLabels.byReplay(m, alphabet, d, System.err);
                System.err.println("[stress] " + labels.labels().size() + " states labelled by replay");
            }
            java.util.Set<Integer> selected = null;
            if (states.equals("per-readout-class")) {
                selected = representatives(m, alphabet, labels);
                System.err.println("[stress] " + selected.size() + " representative state(s) of " + m.size() + " by readout class: " + selected);
            }
            RepetitionOracle.Options o = new RepetitionOracle.Options(kNum, inputFilter, selected,
                    labels == null ? null : labels.labels(), auto, d.invariants());
            if (auto && d.invariants().isEmpty()) {
                System.err.println("--k auto needs an invariants: block in " + adapter.resolve(AdapterDescriptor.FILE_NAME)
                        + " (bound/conservation/monotone templates over OBSERVE fields)");
                return 2;
            }

            RepetitionOracle.Result r;
            try (autosdls.adapter.LineProtocolAdapter a = d.open()) {
                autosdls.adapter.AdapterSUL sul = new autosdls.adapter.AdapterSUL(a, d);
                try {
                    r = RepetitionOracle.run(m, alphabet, sul, o, continuation, System.err);
                } catch (autosdls.adapter.AdapterException e) {
                    System.err.println("[stress] adapter failed: " + e.getMessage());
                    List<autosdls.adapter.TraceLog.Entry> trace = sul.traceLog().entries();
                    trace.subList(Math.max(0, trace.size() - 5), trace.size()).forEach(t -> System.err.println("[stress]   " + t));
                    return 2;
                }
            }
            System.err.println("[stress] " + r.selfLoops() + " self-loops (" + r.skippedSink() + " sink loops skipped), k=" + (auto ? "auto" : kNum)
                    + ", states=" + states + (inputs == null ? "" : ", inputs=" + inputs));
            print(r, System.out);
            if (json != null) {
                java.util.Map<String, Object> doc = new java.util.LinkedHashMap<>();
                doc.put("model", model.toString());
                doc.put("adapter", d.name());
                doc.put("k", auto ? "auto" : kNum);
                doc.put("inputs", inputs);
                doc.put("states", states);
                doc.put("continuation", continuation);
                doc.putAll(r.toJson());
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .enable(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT)
                        .writeValue(json.toFile(), doc);
            }
            return r.divergences().isEmpty() && r.invariantTrips().isEmpty() ? 0 : 1;
        }

        /** One divergence per row, then the counters and invariant trips, then the summary line. */
        static void print(RepetitionOracle.Result r, java.io.PrintStream out) {
            if (!r.divergences().isEmpty()) {
                out.println("| state | readout | kind | input | expected | got | i | reproduction |");
                out.println("|---|---|---|---|---|---|---|---|");
                for (RepetitionOracle.Divergence x : r.divergences()) {
                    String in = x.input() + (x.continuationStep() == null ? "" : " →then " + x.continuationStep());
                    out.println("| s" + x.state() + " | " + (x.readout() == null ? "" : x.readout()) + " | " + x.kind() + " | " + in + " | " + x.expected()
                            + " | " + x.got() + " | " + x.repetitions() + " | " + x.reproduction() + " |");
                }
            }
            if (!r.invariantTrips().isEmpty()) {
                out.println("| state | input | invariant | template | i | evidence readout | reproduction |");
                out.println("|---|---|---|---|---|---|---|");
                for (RepetitionOracle.InvariantTrip t : r.invariantTrips()) {
                    out.println("| s" + t.state() + " | " + t.input() + " | " + t.id() + " | " + t.template() + " | "
                            + t.repetition() + " | " + t.readoutEvidence() + " | " + t.reproduction() + " |");
                }
            }
            if (!r.counters().isEmpty()) {
                out.println("| state | input | field | init | delta | limit | k* | first trip | source |");
                out.println("|---|---|---|---|---|---|---|---|---|");
                for (RepetitionOracle.LoopCounters lc : r.counters()) {
                    for (autosdls.core.stress.CycleArithmetic.Counter c : lc.counters()) {
                        out.println("| s" + lc.state() + " | " + lc.input() + " | " + c.field() + " | " + c.init() + " | "
                                + (c.delta() > 0 ? "+" : "") + c.delta() + " | " + c.limit() + " | " + c.kStar()
                                + " | " + c.firstTrip() + " | " + (c.source().isEmpty() ? "unbounded monotone cycle" : c.source()) + " |");
                    }
                }
            }
            out.println(r.summary());
        }

        /** A full symbol, a base name ({@code CREATE_SA}) or a trailing-* prefix ({@code OTAR*}). */
        static java.util.function.Predicate<String> inputMatcher(List<String> patterns) {
            return symbol -> patterns.stream().anyMatch(p -> p.endsWith("*")
                    ? symbol.startsWith(p.substring(0, p.length() - 1))
                    : p.equals(symbol) || p.equals(autosdls.adapter.Symbols.baseName(symbol)));
        }

        /** One state per readout label class (the one with the shortest access sequence); unlabelled states stay in. */
        static java.util.Set<Integer> representatives(CompactMealy<String, String> m, List<String> inputs, autosdls.core.ltsmin.StateLabels labels) {
            java.util.Map<Integer, List<String>> access = autosdls.core.ltsmin.StateLabels.accessSequences(m, inputs);
            java.util.Map<java.util.Map<String, String>, Integer> best = new java.util.LinkedHashMap<>();
            java.util.Set<Integer> out = new java.util.TreeSet<>();
            for (Integer s : new java.util.TreeSet<>(m.getStates())) {
                if (!access.containsKey(s)) {
                    continue;
                }
                java.util.Map<String, String> lab = labels.labels().get(s);
                if (lab == null || lab.isEmpty()) {
                    out.add(s);
                    continue;
                }
                Integer prev = best.get(lab);
                if (prev == null || access.get(s).size() < access.get(prev).size()) {
                    best.put(lab, s);
                }
            }
            out.addAll(best.values());
            return out;
        }
    }

    @Command(name = "report", description = "(Re)generate the Markdown run report of a learned-automata run directory.")
    static class Report implements Callable<Integer> {
        @Parameters(index = "0", description = "run directory (holds <name>.dot, <name>_info.json, <name>_findings.json)")
        Path runDir;

        @Option(names = "--name", description = "model base name (default: from the *_info.json in the directory)")
        String name;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            String n = name != null ? name : autosdls.core.report.ReportGenerator.modelName(runDir);
            List<PropertySpec> catalogue = Files.isDirectory(c.properties) ? PropertyCatalogue.load(c.properties) : List.of();
            Path out = autosdls.core.report.ReportGenerator.write(runDir, n, catalogue);
            System.out.println("Run report written to " + out);
            return 0;
        }
    }

    @Command(name = "monitor", description = "Passive checking: step the property catalogue over a recorded trace "
            + "(<name>_trace.log), no learner and no SUT; the first BAD of each monitor is its witness.")
    static class Monitor implements Callable<Integer> {
        @Parameters(index = "0", description = "recorded trace (<name>_trace.log of a run, or any file of its lines)")
        Path trace;

        @Option(names = {"-a", "--adapter"}, description = "adapter directory: its adapter.yaml declares the trackers' initial states")
        Path adapter;

        @Option(names = "--initial", description = "machine=state: tracker start state (repeatable); overrides the adapter and the file default")
        java.util.Map<String, String> initial;

        @Option(names = "--json", description = "also write verdicts, witnesses and trace statistics as JSON to this file")
        Path json;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            autosdls.core.property.TraceMonitor.Trace t = autosdls.core.property.TraceMonitor.parse(trace);
            java.util.Map<String, String> init = new java.util.LinkedHashMap<>();
            String source = "file defaults";
            if (adapter != null) {
                init.putAll(AdapterDescriptor.load(adapter).initialStates());
                source = adapter.toString();
            } else {
                // the run's _info.json next to the trace records the adapter's declaration
                String stem = trace.getFileName().toString().replaceAll("_trace\\.log$", "");
                Path info = trace.resolveSibling(stem + "_info.json");
                if (Files.exists(info)) {
                    java.util.Map<String, Object> doc = new com.fasterxml.jackson.databind.ObjectMapper().readValue(info.toFile(), java.util.Map.class);
                    if (doc.get("adapter_initial") instanceof java.util.Map<?, ?> m) {
                        m.forEach((k, v) -> init.put(String.valueOf(k), String.valueOf(v)));
                        source = info.getFileName().toString();
                    }
                }
            }
            if (initial != null) {
                init.putAll(initial);
                source += " + --initial";
            }
            List<PropertySpec> catalogue = PropertyCatalogue.load(c.properties);
            autosdls.core.property.TraceMonitor.Result r = autosdls.core.property.TraceMonitor.check(t, catalogue, init);
            System.out.println("trace " + trace + ": " + t.queries().size() + " queries (each a recorded RESET), " + t.steps()
                    + " steps, " + t.inputs().size() + " inputs; initial states from " + source + " " + init);
            r.report().print(System.out);
            for (autosdls.core.property.TraceMonitor.Tripped x : r.tripped().values()) {
                System.out.println("      " + x.monitor() + ": tripped on " + x.queries() + " quer" + (x.queries() == 1 ? "y" : "ies")
                        + ", first at #" + x.firstQuery() + " step " + x.atStep());
            }
            System.out.println("HOLDS on a trace = not violated on this recording (a statement about the trace, not the implementation)");
            if (json != null) {
                java.util.Map<String, Object> doc = new java.util.LinkedHashMap<>();
                doc.put("trace", trace.toString());
                doc.put("queries", t.queries().size());
                doc.put("steps", t.steps());
                doc.put("inputs", t.inputs());
                doc.put("initial", init);
                doc.put("verdicts", r.report().summary());
                doc.put("findings", r.report().allFindings());
                doc.put("tripped", r.tripped());
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .enable(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT)
                        .writeValue(json.toFile(), doc);
            }
            return r.report().count(autosdls.core.property.Verdict.VIOLATED) > 0 ? 1 : 0;
        }
    }

    @Command(name = "diff", description = "Differential analysis of two learned models: every input whose output differs, "
            + "grouped by the common access sequence (where `compare` gives one separating word).")
    static class Diff implements Callable<Integer> {
        @Parameters(index = "0", description = "reference model (.dot)")
        Path reference;

        @Parameters(index = "1", description = "candidate model (.dot)")
        Path candidate;

        @Option(names = "--relabel-by-base-name", description =
                "the reference uses bare names (REKEY_SA); map them onto the candidate's parametrised symbols by base name")
        boolean relabel;

        @Option(names = "--json", description = "also write the divergence set as JSON (as <run>/<name>_diff.json it is folded into `autosdls report`)")
        Path json;

        @Option(names = "--names", split = ",", description = "how to call the two models in the output (default: file stems)")
        List<String> names;

        static String stem(Path p) {
            return p.getFileName().toString().replaceAll("\\.dot$", "");
        }

        @Override
        public Integer call() throws IOException {
            var ref = autosdls.core.report.ModelIO.readMealy(reference);
            var cand = autosdls.core.report.ModelIO.readMealy(candidate);
            var refModel = relabel
                    ? autosdls.core.report.ModelIO.relabelInputs(ref, ref.getInputAlphabet(), autosdls.core.report.ModelIO.byBaseName(cand.getInputAlphabet()))
                    : ref;
            String refName = names != null && names.size() > 0 ? names.get(0) : stem(reference);
            String candName = names != null && names.size() > 1 ? names.get(1) : stem(candidate);
            var diff = autosdls.core.report.ModelDiff.of(refName, refModel, refModel.getInputAlphabet(), candName, cand, cand.getInputAlphabet());
            diff.print(System.out);
            // the equivalence test of `compare` on the shared alphabet must agree with the enumeration
            var sep = autosdls.core.report.ModelIO.separatingWord(refModel, cand, diff.shared());
            if ((sep == null) != diff.equivalent()) {
                System.err.println("diff: internal disagreement with the equivalence test (separating word " + sep + ")");
                return 2;
            }
            if (json != null) {
                Files.writeString(json, new com.fasterxml.jackson.databind.ObjectMapper()
                        .enable(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT).writeValueAsString(diff.toJson()) + "\n");
                System.err.println("[diff] written to " + json);
            }
            return diff.equivalent() ? 0 : 1;
        }
    }

    @Command(name = "discover", mixinStandardHelpOptions = true,
            description = "Replay and mutate old model paths and corpora; recognize patterns on fresh SUT traces. "
                    + "Exit 0 = configured work completed/generated, 1 = reproduced finding, 3 = limited/incomplete, 2 = error. "
                    + "No safety or equivalence verdict is produced.")
    static class Discover implements Callable<Integer> {
        @Option(names = {"-a", "--adapter"}, required = true, description = "target adapter directory")
        Path adapter;

        @Option(names = {"-o", "--out"}, required = true, description = "new or empty output directory")
        Path out;

        @Option(names = "--generate-only", description = "export candidates without starting the target; CAPS remain unchecked")
        boolean generateOnly;

        @CommandLine.Mixin
        ConfigOptions opts = new ConfigOptions();

        @Override
        public Integer call() throws IOException {
            try {
                RunConfig c = opts.resolve();
                if (Files.exists(out)) {
                    try (var files = Files.list(out)) {
                        if (files.findAny().isPresent()) throw new IllegalArgumentException("output directory is not empty: " + out);
                    }
                }
                AdapterDescriptor d = AdapterDescriptor.load(adapter);
                LearnAlphabet alphabet = AlphabetLoader.load(c.alphabet).select(c.batches);
                d.validateAgainst(alphabet.outputs());
                var sources = autosdls.core.discover.DiscoverySources.load(c.discovery, d);
                var imported = autosdls.core.discover.DiscoverySources.imports(c.discovery);
                if (sources.isEmpty() && imported.isEmpty()) throw new IllegalArgumentException("discovery needs sources, corpora, or traces");
                var patterns = PropertyCatalogue.load(c.properties);
                java.util.Set<String> caps = null;
                if (!generateOnly) {
                    try (var process = d.open()) { caps = process.capabilities(); }
                    if (caps != null) {
                        // same cut as learn (LearnRun): the source models were learned on the CAPS subset
                        var supported = caps;
                        var missing = alphabet.inputs().stream().filter(i -> !supported.contains(autosdls.adapter.Symbols.toWire(i))).toList();
                        if (!missing.isEmpty()) {
                            alphabet = alphabet.restrictToCapabilities(caps);
                            if (alphabet.inputs().isEmpty()) throw new IllegalArgumentException("target CAPS cover none of the selected inputs");
                            System.err.println("[discover] not in target CAPS, dropped: " + missing);
                        }
                    }
                }
                var identity = autosdls.core.report.RunIdentity.of(d, caps, List.of(), c.alphabet);
                identity.put("adapter_outputs", d.codeToOutput());
                identity.put("adapter_default_output", d.defaultOutput());
                identity.put("adapter_initial", d.initialStates());
                for (var source : sources) {
                    if (source.metadata().get("recorded_identity") instanceof java.util.Map<?, ?> prior) {
                        source.metadata().put("identity_differences", autosdls.core.report.RunIdentity.buildDifferences(prior, identity));
                    }
                }
                var target = new autosdls.core.discover.DiscoveryRun.Target(alphabet.inputs(), alphabet.outputs(),
                        d.initialStates(), d.invariants(), identity);
                var result = autosdls.core.discover.DiscoveryRun.run(autosdls.core.validate.SulFactory.adapter(d), target,
                        c.discovery, c.seed, imported, sources, patterns, out, generateOnly, System.err);
                System.out.println("discovery " + result.status() + " — " + out.resolve("discovery_report.md"));
                if (result.status().equals("FAILED")) return 2;
                if (result.confirmed() > 0) return 1;
                return result.status().equals("INCOMPLETE") || result.status().equals("LIMITED") ? 3 : 0;
            } catch (IllegalArgumentException | autosdls.adapter.AdapterException e) {
                System.err.println("[discover] " + e.getMessage());
                return 2;
            }
        }
    }

    @Command(name = "validate", description = "Independent validation of a frozen learned model: reset preflight, then declared "
            + "suite families (random, generic, structured) executed fresh and uncached on the SUT under one symbol budget. "
            + "Exit 0 = AGREES_WITHIN_SCOPE, 1 = DISAGREEMENT, 3 = INCONCLUSIVE, 2 = usage/adapter error. The model is never modified.")
    static class Validate implements Callable<Integer> {
        @Parameters(index = "0", description = "learned model (.dot); its run context is <stem>_info.json next to it")
        Path model;

        @Option(names = {"-a", "--adapter"}, required = true, description = "adapter directory (contains adapter.yaml)")
        Path adapter;

        @Option(names = {"-o", "--out"}, description = "new output directory (default: <run dir>/validation/<dd-MM-yyyy-HH-mm>)")
        Path out;

        @Option(names = "--context", description = "the run's _info.json, when it is not next to the model")
        Path context;

        @Option(names = "--inspect-only", description = "run without a usable run context; the outcome can then never be AGREES_WITHIN_SCOPE")
        boolean inspectOnly;

        @Option(names = "--disposition", description = "JSON array of {item, reason}: reviewed dispositions of the learning run's "
                + "unresolved evidence (items as listed in validation.json prior_unresolved)")
        Path disposition;

        @Option(names = "--regression", description = "file of words to replay as regression evidence (one per line, ';'-separated, "
                + "or a *_counterexamples.jsonl); reported apart from the held-out families")
        Path regression;

        @CommandLine.Mixin
        ConfigOptions cfg;

        @Override
        @SuppressWarnings("unchecked")
        public Integer call() throws IOException {
            RunConfig c = cfg.resolve();
            autosdls.core.validate.ValidationScope scope = autosdls.core.validate.ValidationScope.load(model, context);
            if (!scope.hasContext() && !inspectOnly) {
                scope.contextProblems().forEach(p -> System.err.println("[validate] " + p));
                System.err.println("[validate] no usable run context: pass --context <info.json>, or --inspect-only to run anyway");
                return 2;
            }
            AdapterDescriptor d = AdapterDescriptor.load(adapter);
            java.util.Set<String> caps;
            try (autosdls.adapter.LineProtocolAdapter a = d.open()) {
                caps = a.capabilities();
            } catch (autosdls.adapter.AdapterException e) {
                System.err.println("[validate] adapter failed to start: " + e.getMessage());
                return 2;
            }
            List<String> incompatible = scope.incompatibilities(d.name(), d.codeToOutput(), d.defaultOutput(), caps);
            if (!incompatible.isEmpty()) {
                incompatible.forEach(p -> System.err.println("[validate] incompatible: " + p));
                System.err.println("[validate] rejected before any probe; nothing relabelled or dropped");
                return 2;
            }
            java.util.Map<Integer, String> dispositions = new java.util.HashMap<>();
            if (disposition != null) {
                List<java.util.Map<String, Object>> items = new com.fasterxml.jackson.databind.ObjectMapper()
                        .readValue(disposition.toFile(), List.class);
                for (java.util.Map<String, Object> i : items) {
                    if (!(i.get("item") instanceof Number n) || i.get("reason") == null || i.get("reason").toString().isBlank()) {
                        System.err.println("[validate] --disposition entries need an integer 'item' and a non-empty 'reason': " + i);
                        return 2;
                    }
                    dispositions.put(n.intValue(), i.get("reason").toString());
                }
            }
            List<List<String>> words = regression == null ? List.of() : regressionWords(regression);
            Path runDir = model.toAbsolutePath().getParent();
            Path outDir = out != null ? out : runDir.resolve("validation")
                    .resolve(LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd-MM-yyyy-HH-mm")));
            java.util.Map<String, Object> identity = autosdls.core.report.RunIdentity.of(d, caps, List.of(), null);
            autosdls.core.validate.ValidationRun.Result r;
            try {
                r = autosdls.core.validate.ValidationRun.run(autosdls.core.validate.SulFactory.adapter(d), scope, c.validation,
                        c.seed, identity, new autosdls.core.validate.ValidationRun.Options(dispositions, words), outDir, System.err);
            } catch (IllegalArgumentException e) {
                System.err.println("[validate] " + e.getMessage());
                return 2;
            } catch (autosdls.adapter.AdapterException e) {
                System.err.println("[validate] adapter failed: " + e.getMessage());
                return 2;
            }
            System.out.println("validation " + r.outcome() + " — " + outDir.resolve("validation_report.md"));
            r.reasons().forEach(x -> System.out.println("  - " + x));
            return r.exitCode();
        }

        @SuppressWarnings("unchecked")
        static List<List<String>> regressionWords(Path file) throws IOException {
            List<List<String>> out = new java.util.ArrayList<>();
            if (file.getFileName().toString().endsWith(".jsonl")) {
                for (java.util.Map<String, Object> rec : autosdls.core.explore.EvidenceReader.read(file).records()) {
                    if (rec.get("inputs") instanceof List<?> l) out.add(l.stream().map(String::valueOf).toList());
                }
                return out;
            }
            for (String line : Files.readAllLines(file)) {
                line = line.strip();
                if (line.isEmpty() || line.startsWith("#")) continue;
                out.add(List.of(line.split(";")));
            }
            return out;
        }
    }
}
