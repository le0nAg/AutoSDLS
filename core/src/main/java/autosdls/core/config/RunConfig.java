package autosdls.core.config;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.yaml.snakeyaml.Yaml;

/** {@code config/run.yaml}: every infrastructure choice the architecture defers (§6). */
public final class RunConfig {

    public enum Schedule { end_only, per_hypothesis, per_query, passive }

    public Path alphabet = Path.of("catalogue/alphabet.yaml");
    public List<String> batches = new ArrayList<>();
    public String learner = "ttt";
    public String eqOracle = "wmethod";
    public int maxStates = 6;
    public int minLength = 3;
    public int expectedLength = 5;
    public int bound = 5000;
    public double resetProbability = 0.1;
    public int repetitions = 0;
    public boolean repeatMeasurement = false;
    /**
     * Sound black-box checking (notes/improvements.md §3, Meijer & van de Pol 2019): on every
     * hypothesis the safety monitors run first, then the readout LTL renderings with lasso
     * validation, then the state-equivalence closure of the hypothesis under the adapter readout
     * as a diagnostic cross-check that runs alongside the state-bounded tester — it does not
     * replace it. {@code readout_sufficiency} stays UNPROVEN and HOLDS stays qualified by the
     * bounded tester that completed; the closure never upgrades a verdict. Implies
     * {@code schedule: per_hypothesis}.
     */
    public boolean soundBbc = false;
    /** Sound BBC: how often a lasso's loop is unrolled on the SUL (ω-query bound r). */
    public int unfolds = 3;
    /** Sound BBC: bound on distinct readouts explored per hypothesis (a counter in a state field would never close). */
    public int maxReadouts = 4096;
    public long seed = 0;
    public Schedule schedule = Schedule.end_only;
    /** Property catalogue directory (P4). */
    public Path properties = Path.of("catalogue/properties");
    /** Stop learning at the first SUT-confirmed property violation instead of learning on. */
    public boolean stopOnFirst = false;
    /** Replay every witness on the SUT before reporting it (architecture.md: a hypothesis violation is a candidate). */
    public boolean confirm = true;
    /** The exploration portfolio (notes/improvements.md item 1); disabled by default. */
    public Exploration exploration = new Exploration();

    /**
     * {@code exploration:} — bounded probes {@code RESET · access · experiment · continuation} run
     * ahead of the configured conformance tester on every hypothesis. Budgets cover the probes and
     * their fresh confirmations only, never learner membership queries or the tester.
     */
    public static final class Exploration {
        public static final List<String> STRATEGIES = List.of("bounded_sequences", "cycles", "alternative_histories",
                "trace_frontier", "transition_pairs");
        /** Strategies that also need previously learned models ({@code reference_models:}); never implied by the above. */
        public static final List<String> MODEL_STRATEGIES = List.of("reference_models");
        /** The strategies run when none are configured; the later two are opt-in until measured (improvements.md 1.a). */
        public static final List<String> DEFAULT_STRATEGIES = List.of("bounded_sequences", "cycles", "alternative_histories");

        public boolean enabled = false;
        public long perHypothesisSymbols = 50_000;
        public long totalSymbols = 300_000;
        public int maxQueryLength = 256;
        /** Candidates inspected past one that does not fit the budget before the lane gives up (0: stop at once). */
        public int lookahead = 32;
        /** Candidate-generation work per hypothesis (words built, graph nodes expanded), apart from SUT symbols. */
        public long maxGenerationSteps = 1_000_000;
        public List<String> strategies = new ArrayList<>(DEFAULT_STRATEGIES);
        public int maxHistoriesPerState = 3;
        public int boundedMaxDepth = 2;
        public int cycleMaxLength = 3;
        public int cycleMaxPerState = 8;
        public List<Integer> repetitionCheckpoints = new ArrayList<>(List.of(1, 2, 4, 8, 16));
        /** Cycle slots shared across lengths 1..max_length and first operations, not shortlex-first. */
        public boolean cyclesBalanced = true;
        /** Also probe {@code k-1} and {@code k+1} around every configured checkpoint. */
        public boolean checkpointNeighbors = true;
        /** Extra checkpoints drawn per hypothesis from {@code [1, last configured]}. */
        public int sampledCheckpoints = 2;
        public boolean characterizingSet = true;
        public int maxGenericDepth = 2;
        public int continuationsPerState = 24;
        /** Continuation slots shared round-robin across single, characterizing, useful and generic words. */
        public boolean continuationsBalanced = true;
        public int frontierMaxNodes = 10_000;
        public int frontierMaxExtension = 3;
        public int frontierMaxProbes = 2_000;
        public int pairContinuations = 2;
        public double pairUnguidedShare = 0.25;
        public int freshReplays = 2;
        /** Previously learned models ({@code reference_models} strategy); words only, never membership answers. */
        public List<ReferenceModel> referenceModels = new ArrayList<>();

        /** {@code model}: a DOT; {@code context}: its {@code _info.json}, else the sibling one. */
        public record ReferenceModel(String id, String model, String context) {
            public ReferenceModel {
                if (id == null || id.isBlank() || model == null || model.isBlank()) {
                    throw new IllegalArgumentException("exploration.reference_models entries need id and model");
                }
            }
        }

        /** Positive bounds, known strategies, strictly increasing checkpoints. */
        public void validate() {
            positive("budget.per_hypothesis_symbols", perHypothesisSymbols);
            positive("budget.total_symbols", totalSymbols);
            positive("budget.max_query_length", maxQueryLength);
            positive("access.max_histories_per_state", maxHistoriesPerState);
            positive("cycles.max_length", cycleMaxLength);
            positive("cycles.max_per_state", cycleMaxPerState);
            positive("continuations.max_per_state", continuationsPerState);
            positive("confirmation.fresh_replays", freshReplays);
            positive("budget.max_generation_steps", maxGenerationSteps);
            positive("trace_frontier.max_nodes", frontierMaxNodes);
            positive("trace_frontier.max_extension", frontierMaxExtension);
            positive("trace_frontier.max_probes", frontierMaxProbes);
            positive("transition_pairs.continuations", pairContinuations);
            if (lookahead < 0) throw new IllegalArgumentException("exploration.budget.lookahead must be >= 0");
            if (sampledCheckpoints < 0) throw new IllegalArgumentException("exploration.cycles.sampled_checkpoints must be >= 0");
            if (!(pairUnguidedShare >= 0 && pairUnguidedShare <= 1)) {
                throw new IllegalArgumentException("exploration.transition_pairs.unguided_share must be in [0, 1], got " + pairUnguidedShare);
            }
            if (boundedMaxDepth < 0) throw new IllegalArgumentException("exploration.bounded_sequences.max_depth must be >= 0");
            if (maxGenericDepth < 0) throw new IllegalArgumentException("exploration.continuations.max_generic_depth must be >= 0");
            if (strategies.isEmpty()) throw new IllegalArgumentException("exploration.strategies is empty");
            for (String s : strategies) {
                if (!STRATEGIES.contains(s) && !MODEL_STRATEGIES.contains(s)) {
                    throw new IllegalArgumentException("unknown exploration strategy '" + s + "' ("
                            + String.join("|", STRATEGIES) + "|" + String.join("|", MODEL_STRATEGIES) + ")");
                }
            }
            if (strategies.stream().distinct().count() != strategies.size()) {
                throw new IllegalArgumentException("exploration.strategies lists a strategy twice: " + strategies);
            }
            if (strategies.contains("reference_models") == referenceModels.isEmpty()) {
                throw new IllegalArgumentException("exploration.reference_models must be listed exactly when the reference_models strategy is selected");
            }
            if (referenceModels.stream().map(ReferenceModel::id).distinct().count() != referenceModels.size()) {
                throw new IllegalArgumentException("exploration.reference_models ids must be distinct");
            }
            if (repetitionCheckpoints.isEmpty()) throw new IllegalArgumentException("exploration.cycles.repetition_checkpoints is empty");
            for (int i = 0; i < repetitionCheckpoints.size(); i++) {
                if (repetitionCheckpoints.get(i) < 1 || (i > 0 && repetitionCheckpoints.get(i) <= repetitionCheckpoints.get(i - 1))) {
                    throw new IllegalArgumentException("exploration.cycles.repetition_checkpoints must be positive and strictly increasing: "
                            + repetitionCheckpoints);
                }
            }
        }

        private static void positive(String key, long v) {
            if (v < 1) throw new IllegalArgumentException("exploration." + key + " must be >= 1, got " + v);
        }

        public Map<String, Object> describe() {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("enabled", enabled);
            m.put("per_hypothesis_symbols", perHypothesisSymbols);
            m.put("total_symbols", totalSymbols);
            m.put("max_query_length", maxQueryLength);
            m.put("lookahead", lookahead);
            m.put("max_generation_steps", maxGenerationSteps);
            m.put("strategies", strategies);
            m.put("max_histories_per_state", maxHistoriesPerState);
            m.put("bounded_max_depth", boundedMaxDepth);
            m.put("cycle_max_length", cycleMaxLength);
            m.put("cycle_max_per_state", cycleMaxPerState);
            m.put("repetition_checkpoints", repetitionCheckpoints);
            m.put("cycles_balanced", cyclesBalanced);
            m.put("checkpoint_neighbors", checkpointNeighbors);
            m.put("sampled_checkpoints", sampledCheckpoints);
            m.put("characterizing_set", characterizingSet);
            m.put("max_generic_depth", maxGenericDepth);
            m.put("continuations_per_state", continuationsPerState);
            m.put("continuations_balanced", continuationsBalanced);
            m.put("trace_frontier", Map.of("max_nodes", frontierMaxNodes, "max_extension", frontierMaxExtension,
                    "max_probes", frontierMaxProbes));
            m.put("transition_pairs", Map.of("continuations", pairContinuations, "unguided_share", pairUnguidedShare));
            m.put("fresh_replays", freshReplays);
            m.put("reference_models", referenceModels.stream().map(r -> {
                Map<String, Object> e = new java.util.LinkedHashMap<>();
                e.put("id", r.id());
                e.put("model", r.model());
                e.put("context", r.context());
                return e;
            }).toList());
            return m;
        }

        @SuppressWarnings("unchecked")
        static Exploration parse(Map<String, Object> y) {
            return overlay(new Exploration(), y);
        }

        /** {@code y}'s settings applied over {@code x}, validated. */
        @SuppressWarnings("unchecked")
        static Exploration overlay(Exploration x, Map<String, Object> y) {
            keys("exploration", y, Set.of("enabled", "budget", "strategies", "access", "bounded_sequences", "cycles",
                    "continuations", "confirmation", "trace_frontier", "transition_pairs", "reference_models"));
            if (y.get("enabled") != null) x.enabled = bool("enabled", y.get("enabled"));
            Map<String, Object> b = section(y, "budget", Set.of("per_hypothesis_symbols", "total_symbols", "max_query_length",
                    "lookahead", "max_generation_steps"));
            if (b.get("lookahead") != null) x.lookahead = num("budget.lookahead", b.get("lookahead")).intValue();
            if (b.get("max_generation_steps") != null) x.maxGenerationSteps = num("budget.max_generation_steps", b.get("max_generation_steps")).longValue();
            if (b.get("per_hypothesis_symbols") != null) x.perHypothesisSymbols = num("budget.per_hypothesis_symbols", b.get("per_hypothesis_symbols")).longValue();
            if (b.get("total_symbols") != null) x.totalSymbols = num("budget.total_symbols", b.get("total_symbols")).longValue();
            if (b.get("max_query_length") != null) x.maxQueryLength = num("budget.max_query_length", b.get("max_query_length")).intValue();
            if (y.containsKey("strategies")) {
                if (!(y.get("strategies") instanceof List<?> l)) throw new IllegalArgumentException("exploration.strategies must be a list");
                x.strategies = new ArrayList<>();
                l.forEach(o -> x.strategies.add(String.valueOf(o)));
            }
            Map<String, Object> a = section(y, "access", Set.of("max_histories_per_state"));
            if (a.get("max_histories_per_state") != null) x.maxHistoriesPerState = num("access.max_histories_per_state", a.get("max_histories_per_state")).intValue();
            Map<String, Object> bs = section(y, "bounded_sequences", Set.of("max_depth"));
            if (bs.get("max_depth") != null) x.boundedMaxDepth = num("bounded_sequences.max_depth", bs.get("max_depth")).intValue();
            Map<String, Object> c = section(y, "cycles", Set.of("max_length", "max_per_state", "repetition_checkpoints",
                    "balanced", "checkpoint_neighbors", "sampled_checkpoints"));
            if (c.get("balanced") != null) x.cyclesBalanced = bool("cycles.balanced", c.get("balanced"));
            if (c.get("checkpoint_neighbors") != null) x.checkpointNeighbors = bool("cycles.checkpoint_neighbors", c.get("checkpoint_neighbors"));
            if (c.get("sampled_checkpoints") != null) x.sampledCheckpoints = num("cycles.sampled_checkpoints", c.get("sampled_checkpoints")).intValue();
            if (c.get("max_length") != null) x.cycleMaxLength = num("cycles.max_length", c.get("max_length")).intValue();
            if (c.get("max_per_state") != null) x.cycleMaxPerState = num("cycles.max_per_state", c.get("max_per_state")).intValue();
            if (c.containsKey("repetition_checkpoints")) {
                if (!(c.get("repetition_checkpoints") instanceof List<?> l)) {
                    throw new IllegalArgumentException("exploration.cycles.repetition_checkpoints must be a list");
                }
                x.repetitionCheckpoints = new ArrayList<>();
                l.forEach(o -> x.repetitionCheckpoints.add(num("cycles.repetition_checkpoints", o).intValue()));
            }
            Map<String, Object> k = section(y, "continuations", Set.of("characterizing_set", "max_generic_depth", "max_per_state", "balanced"));
            if (k.get("balanced") != null) x.continuationsBalanced = bool("continuations.balanced", k.get("balanced"));
            if (k.get("characterizing_set") != null) x.characterizingSet = bool("continuations.characterizing_set", k.get("characterizing_set"));
            if (k.get("max_generic_depth") != null) x.maxGenericDepth = num("continuations.max_generic_depth", k.get("max_generic_depth")).intValue();
            if (k.get("max_per_state") != null) x.continuationsPerState = num("continuations.max_per_state", k.get("max_per_state")).intValue();
            Map<String, Object> f = section(y, "confirmation", Set.of("fresh_replays"));
            if (f.get("fresh_replays") != null) x.freshReplays = num("confirmation.fresh_replays", f.get("fresh_replays")).intValue();
            Map<String, Object> tf = section(y, "trace_frontier", Set.of("max_nodes", "max_extension", "max_probes"));
            if (tf.get("max_nodes") != null) x.frontierMaxNodes = num("trace_frontier.max_nodes", tf.get("max_nodes")).intValue();
            if (tf.get("max_extension") != null) x.frontierMaxExtension = num("trace_frontier.max_extension", tf.get("max_extension")).intValue();
            if (tf.get("max_probes") != null) x.frontierMaxProbes = num("trace_frontier.max_probes", tf.get("max_probes")).intValue();
            Map<String, Object> tp = section(y, "transition_pairs", Set.of("continuations", "unguided_share"));
            if (tp.get("continuations") != null) x.pairContinuations = num("transition_pairs.continuations", tp.get("continuations")).intValue();
            if (tp.get("unguided_share") != null) x.pairUnguidedShare = num("transition_pairs.unguided_share", tp.get("unguided_share")).doubleValue();
            if (y.containsKey("reference_models")) {
                if (!(y.get("reference_models") instanceof List<?> l)) throw new IllegalArgumentException("exploration.reference_models must be a list");
                x.referenceModels = new ArrayList<>();
                for (Object o : l) {
                    if (!(o instanceof Map<?, ?> r)) throw new IllegalArgumentException("exploration.reference_models entries must be mappings");
                    keys("exploration.reference_models", (Map<String, Object>) r, Set.of("id", "model", "context"));
                    x.referenceModels.add(new ReferenceModel(str(r.get("id")), str(r.get("model")), str(r.get("context"))));
                }
            }
            x.validate();
            return x;
        }

        private static String str(Object o) {
            return o == null ? null : String.valueOf(o);
        }

        @SuppressWarnings("unchecked")
        private static Map<String, Object> section(Map<String, Object> y, String key, Set<String> allowed) {
            Object o = y.get(key);
            if (o == null) return Map.of();
            if (!(o instanceof Map<?, ?> m)) throw new IllegalArgumentException("exploration." + key + " must be a mapping");
            keys("exploration." + key, (Map<String, Object>) m, allowed);
            return (Map<String, Object>) m;
        }

        private static void keys(String where, Map<String, Object> m, Set<String> allowed) {
            for (String key : m.keySet()) {
                if (!allowed.contains(key)) {
                    throw new IllegalArgumentException("unknown key '" + key + "' in " + where + " (allowed: " + new java.util.TreeSet<>(allowed) + ")");
                }
            }
        }

        private static Number num(String key, Object o) {
            if (!(o instanceof Number n)) throw new IllegalArgumentException("exploration." + key + " must be a number, got '" + o + "'");
            return n;
        }

        private static boolean bool(String key, Object o) {
            if (!(o instanceof Boolean v)) throw new IllegalArgumentException("exploration." + key + " must be true or false, got '" + o + "'");
            return v;
        }
    }

    /**
     * {@code validation:} — independent validation of a frozen model (notes/improvements.md item 5),
     * read only by {@code autosdls validate}. One validation-wide symbol budget covers the reset
     * preflight, the suite families and their fresh confirmations. The model is never refined.
     */
    public static final class Validation {
        public static final List<String> FAMILIES = List.of("random", "generic", "structured");
        public static final List<String> RAW_VARIATION = List.of("diagnostic", "inconclusive");

        public long totalSymbols = 1_000_000;
        /** Part of {@code total_symbols} the reset preflight may spend; it is INCOMPLETE beyond it. */
        public long preflightSymbols = 10_000;
        public int maxQueryLength = 256;
        public int lookahead = 32;
        /** Reset attempts across the session; 0 = unbounded. */
        public long maxResets = 0;
        /** Wall-clock limit in seconds; 0 = unbounded. */
        public long maxSeconds = 0;
        public int freshReplays = 2;
        public boolean stopOnDisagreement = true;
        /** {@code diagnostic}: raw codes varying inside one output class are reported only; {@code inconclusive}: they block acceptance. */
        public String rawVariation = "diagnostic";
        public List<String> families = new ArrayList<>(FAMILIES);
        /** Families that must finish their declared suite for {@code AGREES_WITHIN_SCOPE}; default every configured family. */
        public List<String> required = null;
        /** Optional per-family share of the suite budget (normalised); unlisted families share equally. */
        public Map<String, Double> shares = new java.util.LinkedHashMap<>();
        public int randomWords = 500;
        public int randomMinLength = 1;
        public int randomMaxLength = 20;
        public int genericMaxDepth = 3;
        /** The item-1 generators, frozen: caps sized for a model that is never refined. */
        public Exploration structured = structuredDefaults();
        public boolean preflight = true;
        /** Each {@code history · continuation} pair is repeated this often in-process. */
        public int preflightRepeats = 2;
        public int preflightMaxContinuations = 8;
        public int preflightMaxHistories = 8;
        /** Length of the single-input repetition histories ({@code a^n}); 0 disables them. */
        public int preflightRepeatLength = 8;
        /** Declared histories (e.g. saved-frame or key histories), each a list of inputs. */
        public List<List<String>> preflightHistories = new ArrayList<>();

        /**
         * Every short cycle, not a balanced sample: a frozen model is never refined, and the
         * sampled selection that suits learning makes detection depend on alphabet order (a DOT
         * round trip reorders inputs). Single inputs and the characterizing set as continuations;
         * two-step suffixes come from {@code bounded_sequences} and the {@code generic} family.
         * Measured on the 1.a fixtures: ~8k symbols to reject the one-state cycle_counter+8
         * candidate, ~1M to accept its exact 8-state model.
         */
        static Exploration structuredDefaults() {
            Exploration x = new Exploration();
            x.enabled = true;
            x.strategies = new ArrayList<>(List.of("bounded_sequences", "cycles", "alternative_histories", "transition_pairs"));
            x.cycleMaxLength = 2;
            x.cycleMaxPerState = 64;
            x.maxGenericDepth = 1;
            x.continuationsPerState = 64;
            x.repetitionCheckpoints = new ArrayList<>(List.of(1, 2, 4, 8));
            x.sampledCheckpoints = 0;
            x.maxQueryLength = 256;
            return x;
        }

        public List<String> requiredFamilies() {
            return required == null ? families : required;
        }

        public void validate() {
            vpositive("budget.total_symbols", totalSymbols);
            vpositive("budget.max_query_length", maxQueryLength);
            vpositive("confirmation.fresh_replays", freshReplays);
            vpositive("random.words", randomWords);
            vpositive("random.min_length", randomMinLength);
            vpositive("preflight.repeats", preflightRepeats);
            if (preflightSymbols < 0 || preflightSymbols > totalSymbols) {
                throw new IllegalArgumentException("validation.budget.preflight_symbols must be in [0, total_symbols], got " + preflightSymbols);
            }
            if (lookahead < 0 || maxResets < 0 || maxSeconds < 0) {
                throw new IllegalArgumentException("validation.budget lookahead/max_resets/max_seconds must be >= 0");
            }
            if (randomMaxLength < randomMinLength) {
                throw new IllegalArgumentException("validation.random.max_length must be >= min_length");
            }
            if (genericMaxDepth < 1) throw new IllegalArgumentException("validation.generic.max_depth must be >= 1");
            if (preflightMaxContinuations < 0 || preflightMaxHistories < 0 || preflightRepeatLength < 0) {
                throw new IllegalArgumentException("validation.preflight bounds must be >= 0");
            }
            if (!RAW_VARIATION.contains(rawVariation)) {
                throw new IllegalArgumentException("validation.raw_variation must be " + String.join("|", RAW_VARIATION) + ", got '" + rawVariation + "'");
            }
            if (families.isEmpty()) throw new IllegalArgumentException("validation.families is empty");
            for (String f : families) {
                if (!FAMILIES.contains(f)) throw new IllegalArgumentException("unknown validation family '" + f + "' (" + String.join("|", FAMILIES) + ")");
            }
            if (families.stream().distinct().count() != families.size()) {
                throw new IllegalArgumentException("validation.families lists a family twice: " + families);
            }
            for (String f : requiredFamilies()) {
                if (!families.contains(f)) throw new IllegalArgumentException("validation.required family '" + f + "' is not in families " + families);
            }
            shares.forEach((f, s) -> {
                if (!families.contains(f)) throw new IllegalArgumentException("validation." + f + ".share set for a family not in families");
                if (!(s > 0)) throw new IllegalArgumentException("validation." + f + ".share must be > 0, got " + s);
            });
            structured.validate();
        }

        private static void vpositive(String key, long v) {
            if (v < 1) throw new IllegalArgumentException("validation." + key + " must be >= 1, got " + v);
        }

        public Map<String, Object> describe() {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("total_symbols", totalSymbols);
            m.put("preflight_symbols", preflightSymbols);
            m.put("max_query_length", maxQueryLength);
            m.put("lookahead", lookahead);
            m.put("max_resets", maxResets);
            m.put("max_seconds", maxSeconds);
            m.put("fresh_replays", freshReplays);
            m.put("stop_on_disagreement", stopOnDisagreement);
            m.put("raw_variation", rawVariation);
            m.put("families", families);
            m.put("required", requiredFamilies());
            m.put("shares", shares);
            m.put("random", Map.of("words", randomWords, "min_length", randomMinLength, "max_length", randomMaxLength));
            m.put("generic", Map.of("max_depth", genericMaxDepth));
            Map<String, Object> s = new java.util.LinkedHashMap<>(structured.describe());
            s.remove("enabled");
            s.remove("per_hypothesis_symbols");
            s.remove("total_symbols");
            m.put("structured", s);
            Map<String, Object> p = new java.util.LinkedHashMap<>();
            p.put("enabled", preflight);
            p.put("repeats", preflightRepeats);
            p.put("max_continuations", preflightMaxContinuations);
            p.put("max_histories", preflightMaxHistories);
            p.put("repeat_length", preflightRepeatLength);
            p.put("histories", preflightHistories);
            m.put("preflight", p);
            return m;
        }

        @SuppressWarnings("unchecked")
        static Validation parse(Map<String, Object> y) {
            Validation v = new Validation();
            String w = "validation";
            Exploration.keys(w, y, Set.of("budget", "confirmation", "stop_on_disagreement", "raw_variation", "families",
                    "required", "random", "generic", "structured", "preflight"));
            Map<String, Object> b = vsection(y, "budget", Set.of("total_symbols", "preflight_symbols", "max_query_length",
                    "lookahead", "max_resets", "max_seconds"));
            if (b.get("total_symbols") != null) v.totalSymbols = vnum("budget.total_symbols", b.get("total_symbols")).longValue();
            if (b.get("preflight_symbols") != null) v.preflightSymbols = vnum("budget.preflight_symbols", b.get("preflight_symbols")).longValue();
            if (b.get("max_query_length") != null) v.maxQueryLength = vnum("budget.max_query_length", b.get("max_query_length")).intValue();
            if (b.get("lookahead") != null) v.lookahead = vnum("budget.lookahead", b.get("lookahead")).intValue();
            if (b.get("max_resets") != null) v.maxResets = vnum("budget.max_resets", b.get("max_resets")).longValue();
            if (b.get("max_seconds") != null) v.maxSeconds = vnum("budget.max_seconds", b.get("max_seconds")).longValue();
            Map<String, Object> c = vsection(y, "confirmation", Set.of("fresh_replays"));
            if (c.get("fresh_replays") != null) v.freshReplays = vnum("confirmation.fresh_replays", c.get("fresh_replays")).intValue();
            if (y.get("stop_on_disagreement") != null) v.stopOnDisagreement = vbool("stop_on_disagreement", y.get("stop_on_disagreement"));
            if (y.get("raw_variation") != null) v.rawVariation = y.get("raw_variation").toString();
            if (y.containsKey("families")) v.families = vlist("families", y.get("families"));
            if (y.containsKey("required")) v.required = vlist("required", y.get("required"));
            Map<String, Object> r = vsection(y, "random", Set.of("words", "min_length", "max_length", "share"));
            if (r.get("words") != null) v.randomWords = vnum("random.words", r.get("words")).intValue();
            if (r.get("min_length") != null) v.randomMinLength = vnum("random.min_length", r.get("min_length")).intValue();
            if (r.get("max_length") != null) v.randomMaxLength = vnum("random.max_length", r.get("max_length")).intValue();
            if (r.get("share") != null) v.shares.put("random", vnum("random.share", r.get("share")).doubleValue());
            Map<String, Object> g = vsection(y, "generic", Set.of("max_depth", "share"));
            if (g.get("max_depth") != null) v.genericMaxDepth = vnum("generic.max_depth", g.get("max_depth")).intValue();
            if (g.get("share") != null) v.shares.put("generic", vnum("generic.share", g.get("share")).doubleValue());
            if (y.containsKey("structured")) {
                if (!(y.get("structured") instanceof Map<?, ?> s)) throw new IllegalArgumentException("validation.structured must be a mapping");
                Map<String, Object> st = new java.util.LinkedHashMap<>((Map<String, Object>) s);
                Object share = st.remove("share");
                if (share != null) v.shares.put("structured", vnum("structured.share", share).doubleValue());
                Exploration.keys("validation.structured", st, Set.of("strategies", "access", "bounded_sequences", "cycles",
                        "continuations", "transition_pairs", "share"));
                v.structured = Exploration.overlay(structuredDefaults(), st);
            }
            Map<String, Object> p = vsection(y, "preflight", Set.of("enabled", "repeats", "max_continuations", "max_histories",
                    "repeat_length", "histories"));
            if (p.get("enabled") != null) v.preflight = vbool("preflight.enabled", p.get("enabled"));
            if (p.get("repeats") != null) v.preflightRepeats = vnum("preflight.repeats", p.get("repeats")).intValue();
            if (p.get("max_continuations") != null) v.preflightMaxContinuations = vnum("preflight.max_continuations", p.get("max_continuations")).intValue();
            if (p.get("max_histories") != null) v.preflightMaxHistories = vnum("preflight.max_histories", p.get("max_histories")).intValue();
            if (p.get("repeat_length") != null) v.preflightRepeatLength = vnum("preflight.repeat_length", p.get("repeat_length")).intValue();
            if (p.containsKey("histories")) {
                v.preflightHistories = new ArrayList<>();
                for (String h : vlist("preflight.histories", p.get("histories"))) {
                    v.preflightHistories.add(List.of(h.split(";")));
                }
            }
            v.validate();
            return v;
        }

        @SuppressWarnings("unchecked")
        private static Map<String, Object> vsection(Map<String, Object> y, String key, Set<String> allowed) {
            Object o = y.get(key);
            if (o == null) return Map.of();
            if (!(o instanceof Map<?, ?> m)) throw new IllegalArgumentException("validation." + key + " must be a mapping");
            Exploration.keys("validation." + key, (Map<String, Object>) m, allowed);
            return (Map<String, Object>) m;
        }

        private static List<String> vlist(String key, Object o) {
            if (!(o instanceof List<?> l)) throw new IllegalArgumentException("validation." + key + " must be a list");
            List<String> out = new ArrayList<>();
            l.forEach(x -> out.add(String.valueOf(x)));
            return out;
        }

        private static Number vnum(String key, Object o) {
            if (!(o instanceof Number n)) throw new IllegalArgumentException("validation." + key + " must be a number, got '" + o + "'");
            return n;
        }

        private static boolean vbool(String key, Object o) {
            if (!(o instanceof Boolean x)) throw new IllegalArgumentException("validation." + key + " must be true or false, got '" + o + "'");
            return x;
        }
    }

    /** {@code validation:}; validated when loaded, used only by {@code autosdls validate}. */
    public Validation validation = new Validation();

    public autosdls.core.discover.DiscoveryConfig discovery = new autosdls.core.discover.DiscoveryConfig();

    /**
     * Settings that cannot run together. The legacy repetition oracle keeps its own meaning, so
     * enabling it next to the exploration portfolio is rejected rather than silently running both.
     */
    public void validate() {
        if (repetitions < 0) throw new IllegalArgumentException("repetitions must be >= 0");
        if (exploration.enabled && repetitions > 0) {
            throw new IllegalArgumentException("equivalence.repetitions (legacy self-loop probes) and exploration.enabled are "
                    + "exclusive: the cycles strategy with repetition_checkpoints covers repeated self-loops");
        }
        exploration.validate();
        discovery.validate();
    }

    public static RunConfig defaults() {
        return new RunConfig();
    }

    @SuppressWarnings("unchecked")
    public static RunConfig load(Path file) throws IOException {
        RunConfig c = new RunConfig();
        Map<String, Object> y;
        try (InputStream is = Files.newInputStream(file)) {
            y = new Yaml().load(is);
        }
        if (y == null) {
            return c;
        }
        if (y.get("alphabet") != null) {
            c.alphabet = Path.of(y.get("alphabet").toString());
        }
        if (y.get("batches") instanceof List<?> l) {
            c.batches = new ArrayList<>();
            l.forEach(o -> c.batches.add(o.toString()));
        }
        if (y.get("learner") != null) {
            c.learner = y.get("learner").toString();
        }
        if (y.get("repeat_measurement") != null) {
            if (!(y.get("repeat_measurement") instanceof Boolean enabled)) {
                throw new IllegalArgumentException("repeat_measurement must be true or false");
            }
            c.repeatMeasurement = enabled;
        }
        if (y.get("equivalence") instanceof Map<?, ?> eq) {
            Map<String, Object> e = (Map<String, Object>) eq;
            if (e.get("oracle") != null) c.eqOracle = e.get("oracle").toString();
            if (e.get("max_states") != null) c.maxStates = ((Number) e.get("max_states")).intValue();
            if (e.get("min_length") != null) c.minLength = ((Number) e.get("min_length")).intValue();
            if (e.get("expected_length") != null) c.expectedLength = ((Number) e.get("expected_length")).intValue();
            if (e.get("bound") != null) c.bound = ((Number) e.get("bound")).intValue();
            if (e.get("reset_probability") != null) c.resetProbability = ((Number) e.get("reset_probability")).doubleValue();
            if (e.get("repetitions") != null) c.repetitions = ((Number) e.get("repetitions")).intValue();
            if (e.get("sound_bbc") != null) c.soundBbc = Boolean.parseBoolean(e.get("sound_bbc").toString());
            if (e.get("unfolds") != null) c.unfolds = ((Number) e.get("unfolds")).intValue();
            if (e.get("max_readouts") != null) c.maxReadouts = ((Number) e.get("max_readouts")).intValue();
        }
        if (y.get("seed") != null) {
            c.seed = ((Number) y.get("seed")).longValue();
        }
        if (y.get("schedule") != null) {
            c.schedule = Schedule.valueOf(y.get("schedule").toString());
        }
        if (y.get("check") instanceof Map<?, ?> ck) {
            Map<String, Object> k = (Map<String, Object>) ck;
            if (k.get("properties") != null) c.properties = Path.of(k.get("properties").toString());
            if (k.get("stop_on_first") != null) c.stopOnFirst = Boolean.parseBoolean(k.get("stop_on_first").toString());
            if (k.get("confirm") != null) c.confirm = Boolean.parseBoolean(k.get("confirm").toString());
        }
        if (y.containsKey("exploration")) {
            if (!(y.get("exploration") instanceof Map<?, ?> ex)) throw new IllegalArgumentException("exploration must be a mapping");
            c.exploration = Exploration.parse((Map<String, Object>) ex);
        }
        if (y.containsKey("validation")) {
            if (!(y.get("validation") instanceof Map<?, ?> va)) throw new IllegalArgumentException("validation must be a mapping");
            c.validation = Validation.parse((Map<String, Object>) va);
        }
        if (y.containsKey("discovery")) {
            if (!(y.get("discovery") instanceof Map<?, ?> d)) throw new IllegalArgumentException("discovery must be a mapping");
            c.discovery = autosdls.core.discover.DiscoveryConfig.parse(d);
        }
        c.validate();
        return c;
    }

    /** Flat view for {@code stats.json}, so a model always ships with the budget that produced it. */
    public Map<String, Object> describe() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("alphabet", alphabet.toString());
        m.put("batches", batches);
        m.put("learner", learner);
        m.put("eq_oracle", eqOracle);
        m.put("max_states", maxStates);
        m.put("min_length", minLength);
        m.put("expected_length", expectedLength);
        m.put("bound", bound);
        m.put("reset_probability", resetProbability);
        m.put("repetitions", repetitions);
        m.put("repeat_measurement", repeatMeasurement);
        m.put("sound_bbc", soundBbc);
        m.put("unfolds", unfolds);
        m.put("max_readouts", maxReadouts);
        m.put("seed", seed);
        m.put("schedule", schedule.name());
        m.put("properties", properties.toString());
        m.put("stop_on_first", stopOnFirst);
        m.put("confirm", confirm);
        m.put("exploration", exploration.describe());
        m.put("discovery", discovery.describe());
        return m;
    }
}
