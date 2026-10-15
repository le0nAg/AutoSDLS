package autosdls.core.discover;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import autosdls.adapter.AdapterDescriptor;
import autosdls.core.ltsmin.StateLabels;
import autosdls.core.property.MonitorDfa;
import autosdls.core.property.ProductSearch;
import autosdls.core.property.PropertyChecker;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.TraceMonitor;
import autosdls.core.report.ModelDiff;
import autosdls.core.report.RunIdentity;
import autosdls.core.validate.ValidationScope;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;
import com.fasterxml.jackson.databind.ObjectMapper;

public final class DiscoverySources {
    public record Source(String id, Path modelPath, CompactMealy<String, String> model, List<String> inputs,
                         Map<String, Object> metadata, boolean compare) {}

    private DiscoverySources() {}

    public static List<Source> load(DiscoveryConfig config, AdapterDescriptor target) throws IOException {
        List<Source> result = new ArrayList<>();
        for (var source : config.sources) {
            var scope = ValidationScope.load(DiscoveryConfig.path(source.model()), DiscoveryConfig.path(source.context()));
            boolean compare = source.role().equals("compare");
            List<String> differences = scope.comparisonIncompatibilities(target.name(), target.codeToOutput(),
                    target.defaultOutput(), target.initialStates());
            if (compare && (!scope.hasContext() || !differences.isEmpty()))
                throw new IllegalArgumentException("compare source " + source.id() + ": " + scope.contextProblems() + differences);
            Map<String, Object> metadata = new LinkedHashMap<>(scope.toJson());
            metadata.put("id", source.id());
            metadata.put("role", source.role());
            metadata.put("mapping_differences", differences);
            metadata.put("recorded_identity", scope.info() == null ? RunIdentity.UNKNOWN : scope.info().getOrDefault("identity", RunIdentity.UNKNOWN));
            metadata.put("qualification", "Inputs execute under current target bindings; comparisons are behavioral, not normative.");
            result.add(new Source(source.id(), scope.model(), scope.mealy(), scope.inputs(), metadata, compare));
        }
        return List.copyOf(result);
    }

    public static List<DiscoveryCorpus.Entry> imports(DiscoveryConfig config) throws IOException {
        List<DiscoveryCorpus.Entry> result = new ArrayList<>();
        for (String file : config.corpora) result.addAll(DiscoveryCorpus.read(DiscoveryConfig.path(file)));
        for (String file : config.traces) {
            Path path = DiscoveryConfig.path(file);
            String source = "trace:" + RunIdentity.sha256(path);
            Map<String, Object> context = traceContext(path);
            for (var query : TraceMonitor.parse(path).queries()) {
                result.add(DiscoveryCorpus.entry(query.inputs(), source, List.of(), "recorded_trace",
                        Map.of("path", path.toString(), "query", query.index(), "prior_outputs", query.outputs()), context));
            }
        }
        return result;
    }

    /** The context of {@code <name>_trace.log} from its run's {@code <name>_info.json}; {@code null} (unknown) without one. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> traceContext(Path trace) throws IOException {
        String name = trace.getFileName().toString();
        if (!name.endsWith("_trace.log")) return null;
        Path info = trace.resolveSibling(name.substring(0, name.length() - "_trace.log".length()) + "_info.json");
        if (!Files.isRegularFile(info)) return null;
        return DiscoveryCorpus.context(new ObjectMapper().readValue(info.toFile(), Map.class));
    }

    /**
     * @param stats receives per-source generation facts for the manifest (model mutant counts)
     */
    static Iterator<DiscoveryCorpus.Entry> seeds(List<Source> sources, List<DiscoveryCorpus.Entry> imported,
                                                DiscoveryConfig c, DiscoveryRun.Target target, List<PropertySpec> patterns,
                                                Map<String, Object> stats) {
        Map<String, Object> context = target.context();
        List<Iterator<DiscoveryCorpus.Entry>> lanes = new ArrayList<>();
        lanes.add(imported.iterator());
        List<List<String>> histories = imported.stream().map(DiscoveryCorpus.Entry::inputs).distinct().toList();
        for (Source source : sources) {
            String provenance = source.id() + ":" + source.metadata().getOrDefault("model_sha256", "unknown");
            var accesses = StateLabels.accessSequences(source.model(), source.inputs());
            Stream<DiscoveryCorpus.Entry> covers = accesses.values().stream().flatMap(access ->
                    continuations(source.inputs(), c.continuationDepth + 1).map(suffix -> {
                        var word = new ArrayList<>(access);
                        word.addAll(suffix);
                        return DiscoveryCorpus.entry(word, provenance, List.of(), "model_path",
                                Map.of("access", access, "continuation", suffix), context);
                    }));
            lanes.add(covers.iterator());
            if (c.suffixSeeds && source.model().size() > 1) {
                // distinguishing experiments of the old model, after its own and imported histories:
                // words cross models, state identities do not
                List<List<String>> w = Automata.characterizingSet(source.model(), source.inputs()).stream().map(Word::asList).toList();
                List<List<String>> prefixes = Stream.concat(accesses.values().stream(), histories.stream()).distinct().toList();
                lanes.add(w.stream().flatMap(suffix -> prefixes.stream().map(access -> {
                    var word = new ArrayList<>(access);
                    word.addAll(suffix);
                    return DiscoveryCorpus.entry(word, provenance, List.of(), "model_suffix",
                            Map.of("access", access, "suffix", suffix), context);
                })).iterator());
            }
            if (c.modelMutants.enabled) {
                var mutants = DiscoveryModelMutants.words(source, target.outputs(), c.modelMutants.maxPerSource, provenance, context);
                stats.put(source.id(), mutants.toJson());
                lanes.add(mutants.words().iterator());
            }
            if (c.patternSeeds) {
                lanes.add(patterns.stream().filter(p -> p.applicable(source.inputs())).flatMap(p -> {
                    var dfa = MonitorDfa.compile(p, target.initial().get(p.machine()), Set.of(), source.inputs(), PropertyChecker.withSinks(target.outputs()));
                    return ProductSearch.search(source.model(), source.inputs(), dfa).stream()
                            .map(w -> DiscoveryCorpus.entry(w.inputs().asList(), provenance, List.of(), "model_pattern",
                                    Map.of("monitor", p.monitorName(), "predicted_outputs", w.outputs().asList()), context));
                }).iterator());
            }
        }
        for (int a = 0; a < sources.size(); a++) for (int b = a + 1; b < sources.size(); b++) {
            Source x = sources.get(a), y = sources.get(b);
            if (!x.compare() || !y.compare()) continue;
            lanes.add(ModelDiff.of(x.id(), x.model(), x.inputs(), y.id(), y.model(), y.inputs()).groups().stream()
                    .flatMap(g -> g.differences().stream().map(d -> {
                        var word = new ArrayList<>(g.prefix());
                        word.add(d.input());
                        return DiscoveryCorpus.entry(word, x.id() + ":" + y.id(), List.of(), "model_difference", Map.of(), context);
                    })).iterator());
        }
        return DiscoveryMutations.roundRobin(lanes);
    }

    private static Stream<List<String>> continuations(List<String> alphabet, int depth) {
        if (depth == 0) return Stream.of(List.of());
        return Stream.concat(Stream.of(List.of()), alphabet.stream().flatMap(i -> continuations(alphabet, depth - 1).map(tail -> {
            var word = new ArrayList<String>();
            word.add(i);
            word.addAll(tail);
            return List.copyOf(word);
        })));
    }
}
