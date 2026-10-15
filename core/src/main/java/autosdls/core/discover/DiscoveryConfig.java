package autosdls.core.discover;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Explicit search bounds; exhaustion never establishes equivalence or safety. */
public final class DiscoveryConfig {
    private static final Set<String> OPERATORS = Set.of("insert", "delete", "substitute", "swap", "repeat", "splice");
    public record Source(String id, String model, String context, String role) {
        public Source {
            if (id == null || id.isBlank() || model == null || model.isBlank())
                throw new IllegalArgumentException("discovery source needs id and model");
            if (role == null) role = "guide";
            if (!Set.of("guide", "compare").contains(role))
                throw new IllegalArgumentException("discovery source role must be guide or compare");
        }
    }
    public List<Source> sources = List.of();
    public List<String> corpora = List.of();
    public List<String> traces = List.of();
    public List<String> operators = List.of("repeat", "insert", "delete", "substitute", "swap", "splice");
    public List<Integer> repetitions = List.of(2, 4, 16, 64);
    public int generations = 1;
    public int confirmations = 2;
    @JsonProperty("max_candidates") public int maxCandidates = 10000;
    @JsonProperty("max_length") public int maxLength = 1024;
    @JsonProperty("continuation_depth") public int continuationDepth = 1;
    @JsonProperty("pattern_seeds") public boolean patternSeeds = true;
    /** Each source's characterizing set after its access paths and the imported histories. */
    @JsonProperty("suffix_seeds") public boolean suffixSeeds = true;
    /** {@code novelty}: mutate parents with new behavior first (none is dropped); {@code shuffle}: seeded order only. */
    @JsonProperty("parent_selection") public String parentSelection = "novelty";
    /** Re-emit imported words recorded under different symbol bindings as new experiments instead of excluding them. */
    public boolean transfer = false;
    @JsonProperty("model_mutants") public ModelMutants modelMutants = new ModelMutants();

    /** Alternative models whose distinguishing words become seeds; mutants never answer queries. */
    public static final class ModelMutants {
        public boolean enabled = false;
        @JsonProperty("max_per_source") public int maxPerSource = 500;
    }

    public void validate() {
        if (generations < 0 || confirmations < 1 || maxCandidates < 1 || maxLength < 1 || continuationDepth < 0)
            throw new IllegalArgumentException("invalid discovery bounds: generations/depth >= 0; confirmations/candidates/length >= 1");
        if (operators == null || !OPERATORS.containsAll(operators) || Set.copyOf(operators).size() != operators.size())
            throw new IllegalArgumentException("discovery.operators must be distinct members of " + OPERATORS);
        if (repetitions == null || repetitions.isEmpty() || repetitions.stream().anyMatch(n -> n == null || n < 2))
            throw new IllegalArgumentException("discovery.repetitions must contain integers >= 2");
        if (!Set.of("novelty", "shuffle").contains(parentSelection))
            throw new IllegalArgumentException("discovery.parent_selection must be novelty or shuffle");
        if (modelMutants == null || modelMutants.maxPerSource < 1)
            throw new IllegalArgumentException("discovery.model_mutants.max_per_source must be >= 1");
        if (sources == null || corpora == null || traces == null || sources.stream().map(Source::id).distinct().count() != sources.size())
            throw new IllegalArgumentException("discovery sources/corpora/traces required; source ids must be distinct");
    }

    public static DiscoveryConfig parse(Map<?, ?> values) {
        DiscoveryConfig c = new ObjectMapper().disable(com.fasterxml.jackson.databind.MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .disable(com.fasterxml.jackson.databind.DeserializationFeature.ACCEPT_FLOAT_AS_INT)
                .convertValue(values, DiscoveryConfig.class);
        c.validate();
        return c;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> describe() {
        return new ObjectMapper().convertValue(this, Map.class);
    }

    /** Like the other run settings, paths are relative to the invocation working directory. */
    public static Path path(String value) { return value == null ? null : Path.of(value).toAbsolutePath().normalize(); }
}
