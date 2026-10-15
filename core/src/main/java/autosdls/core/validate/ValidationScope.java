package autosdls.core.validate;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.ObjectMapper;

import autosdls.adapter.Symbols;
import autosdls.core.property.PropertySpec;
import autosdls.core.report.ModelIO;
import autosdls.core.report.RunIdentity;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * The frozen model and the run context it was learned in ({@code <stem>_info.json}): inputs,
 * adapter, raw-status → output mapping, identity and any unresolved learning evidence. Scope comes
 * from here, never from today's default batches. An incompatible SUT is rejected before any probe
 * ({@link #incompatibilities}); missing context only prevents acceptance ({@link #contextProblems}).
 */
public final class ValidationScope {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final Path model;
    private final CompactMealy<String, String> mealy;
    private final String modelHash;
    private final List<String> inputs;
    private final Path infoPath;
    private final Map<String, Object> info;
    private final String infoHash;
    private final List<String> contextProblems = new ArrayList<>();
    private final List<Map<String, Object>> priorUnresolved = new ArrayList<>();

    private ValidationScope(Path model, CompactMealy<String, String> mealy, String modelHash, Path infoPath,
                            Map<String, Object> info, String infoHash) {
        this.model = model;
        this.mealy = mealy;
        this.modelHash = modelHash;
        this.inputs = List.copyOf(mealy.getInputAlphabet());
        this.infoPath = infoPath;
        this.info = info;
        this.infoHash = infoHash;
        if (info == null) {
            contextProblems.add("no run context (" + (infoPath == null ? "none given" : infoPath + " missing")
                    + "): the inputs' mapping and setup are not established");
            return;
        }
        for (String k : List.of("inputs", "adapter", "adapter_outputs")) {
            if (info.get(k) == null) contextProblems.add("run context lacks '" + k + "'");
        }
        if (info.get("inputs") instanceof List<?> recorded) {
            Set<String> want = new TreeSet<>();
            recorded.forEach(o -> want.add(String.valueOf(o)));
            if (!want.equals(new TreeSet<>(inputs))) {
                contextProblems.add("model inputs " + new TreeSet<>(inputs) + " differ from the run's recorded inputs " + want);
            }
        }
        if (Boolean.FALSE.equals(info.get("evidence_consistent"))) {
            priorUnresolved.add(Map.of("kind", "EVIDENCE_INCONSISTENT", "source", "learning run",
                    "detail", "the learning run recorded evidence_consistent = false"));
        }
        if (info.get("exploration") instanceof Map<?, ?> ex && ex.get("unresolved_evidence") instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> u = new LinkedHashMap<>();
                u.put("source", "learning run exploration");
                if (o instanceof Map<?, ?> m) m.forEach((k, v) -> u.put(String.valueOf(k), v));
                priorUnresolved.add(u);
            }
        }
    }

    /**
     * @param context the run's {@code _info.json}; {@code null} looks for {@code <stem>_info.json}
     *                next to the model
     */
    @SuppressWarnings("unchecked")
    public static ValidationScope load(Path model, Path context) throws IOException {
        CompactMealy<String, String> m = ModelIO.readMealy(model);
        Path infoPath = context;
        if (infoPath == null) {
            String stem = model.getFileName().toString().replaceAll("\\.dot$", "");
            infoPath = model.toAbsolutePath().resolveSibling(stem + "_info.json");
        }
        Map<String, Object> info = Files.exists(infoPath) ? JSON.readValue(infoPath.toFile(), Map.class) : null;
        return new ValidationScope(model, m, RunIdentity.sha256(model), infoPath, info,
                info == null ? null : RunIdentity.sha256(infoPath));
    }

    /** For simulators and tests: a model with the given context map (or {@code null}). */
    static ValidationScope of(Path model, CompactMealy<String, String> m, String hash, Map<String, Object> info) {
        return new ValidationScope(model, m, hash, null, info, null);
    }

    /**
     * Reasons this SUT cannot validate this model at all: a different adapter, a different
     * status mapping, model outputs the adapter cannot produce, or inputs it does not support.
     * Nothing is relabelled or dropped to make the scope fit.
     *
     * @param caps the adapter's CAPS (wire form), or {@code null} to skip that check
     */
    public List<String> incompatibilities(String adapterName, Map<Integer, String> codeToOutput, String defaultOutput,
                                          Set<String> caps) {
        List<String> out = new ArrayList<>();
        if (info != null && info.get("adapter") != null && !info.get("adapter").equals(adapterName)) {
            out.add("model was learned with adapter '" + info.get("adapter") + "', not '" + adapterName + "'");
        }
        if (info != null && info.get("adapter_outputs") instanceof Map<?, ?> rec) {
            Map<String, String> recorded = new TreeMap<>();
            rec.forEach((k, v) -> recorded.put(String.valueOf(k), String.valueOf(v)));
            Map<String, String> now = new TreeMap<>();
            codeToOutput.forEach((k, v) -> now.put(String.valueOf(k), v));
            if (!recorded.equals(now)) {
                out.add("adapter status mapping " + now + " differs from the run's " + recorded);
            }
        }
        Set<String> producible = new TreeSet<>(codeToOutput.values());
        if (defaultOutput != null) producible.add(defaultOutput);
        Set<String> foreign = new TreeSet<>();
        for (int s = 0; s < mealy.size(); s++) {
            for (String i : inputs) {
                String o = mealy.getOutput(s, i);
                if (o != null && !producible.contains(o) && !PropertySpec.isLostOutput(o)) foreign.add(o);
            }
        }
        if (!foreign.isEmpty()) out.add("model outputs " + foreign + " are not produced by the adapter's mapping");
        if (caps != null) {
            List<String> unsupported = inputs.stream().filter(i -> !caps.contains(Symbols.toWire(i))).toList();
            if (!unsupported.isEmpty()) out.add("adapter CAPS do not cover model inputs " + unsupported);
        }
        return out;
    }

    /**
     * {@link #incompatibilities} plus the adapter's initial tracker states: what keeps an old
     * model's predictions from being compared with this target's observations. Build differences
     * are not included; version-regression comparisons need them recorded, not rejected.
     */
    public List<String> comparisonIncompatibilities(String adapterName, Map<Integer, String> codeToOutput,
                                                    String defaultOutput, Map<String, String> initialStates) {
        List<String> out = incompatibilities(adapterName, codeToOutput, defaultOutput, null);
        Object initial = info == null ? null : info.get("adapter_initial");
        if (!initialStates.equals(initial)) out.add("recorded initial states are missing or differ from target: " + initial);
        return out;
    }

    /** SUT-build fields recorded at learning time that differ now (unknown on either side is skipped). */
    public List<String> identityDifferences(Map<String, Object> current) {
        if (info == null || !(info.get("identity") instanceof Map<?, ?> learned)) return List.of();
        return RunIdentity.buildDifferences(learned, current);
    }

    public boolean hasContext() {
        return contextProblems.isEmpty();
    }

    public List<String> contextProblems() { return contextProblems; }
    public List<Map<String, Object>> priorUnresolved() { return priorUnresolved; }
    public Path model() { return model; }
    public CompactMealy<String, String> mealy() { return mealy; }
    public String modelHash() { return modelHash; }
    public List<String> inputs() { return inputs; }
    public Map<String, Object> info() { return info; }

    /** {@code <stem>} of {@code <stem>.dot}: the run's file prefix. */
    public String stem() {
        return model.getFileName().toString().replaceAll("\\.dot$", "");
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("model", model.toString());
        m.put("model_sha256", modelHash);
        m.put("model_states", mealy.size());
        m.put("inputs", inputs);
        m.put("context", infoPath == null ? null : infoPath.toString());
        m.put("context_sha256", infoHash);
        m.put("context_status", hasContext() ? "OK" : "INSUFFICIENT");
        m.put("context_problems", contextProblems);
        if (info != null) {
            m.put("adapter", info.get("adapter"));
            m.put("adapter_outputs", info.get("adapter_outputs"));
            m.put("learning_config", info.get("config"));
            m.put("learning_identity", info.getOrDefault("identity", RunIdentity.UNKNOWN));
        }
        m.put("prior_unresolved", priorUnresolved.size());
        return m;
    }
}
