package autosdls.core.discover;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;
import autosdls.core.report.RunIdentity;

/**
 * Immutable words with lineage. Imported observations are seeds, never cached SUT answers.
 * Version 2 records carry the {@link #context} the word was proposed under, so a word whose
 * symbol meaning may differ is excluded (or explicitly transferred) rather than silently replayed.
 */
public final class DiscoveryCorpus {
    private static final ObjectMapper JSON = new ObjectMapper().enable(com.fasterxml.jackson.databind.SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    /** Context fields that fix what a symbol and an output mean; a difference makes a word a different experiment. */
    static final List<String> BINDING_KEYS = List.of("adapter", "alphabet_sha256", "output_mapping_sha256", "default_output", "initial", "ep_dialect");
    /** Context fields that only identify the build; recorded, never rejected (version regression needs them). */
    static final List<String> BUILD_KEYS = List.of("image_id", "command");

    public record Entry(int schema_version, String id, List<String> inputs, String source,
                        List<String> parents, String operator, Map<String, Object> arguments,
                        @JsonInclude(JsonInclude.Include.NON_NULL) Map<String, Object> context) {
        public Entry {
            if ((schema_version != 1 && schema_version != 2) || id == null || source == null || operator == null)
                throw new IllegalArgumentException("invalid discovery corpus record/version");
            if (schema_version == 1 && context != null) throw new IllegalArgumentException("schema 1 records carry no context");
            inputs = List.copyOf(inputs);
            parents = List.copyOf(parents);
            arguments = Map.copyOf(arguments);
            context = context == null ? null : Map.copyOf(context);
        }
    }

    /** How an entry's context relates to the target's; empty lists mean nothing to report. */
    public record Compatibility(List<String> binding, List<String> build, List<String> unknown) {
        boolean compatible() { return binding.isEmpty(); }
        Map<String, Object> toJson() { return Map.of("binding", binding, "build", build, "unknown", unknown); }
    }

    private DiscoveryCorpus() {}

    public static Entry seed(List<String> inputs, String source) {
        return entry(inputs, source, List.of(), "seed", Map.of());
    }

    /** A version-1 record: no recorded context. */
    public static Entry entry(List<String> inputs, String source, List<String> parents,
                              String operator, Map<String, Object> arguments) {
        return entry(inputs, source, parents, operator, arguments, null);
    }

    /** A version-2 record when {@code context} is given, else version 1. */
    public static Entry entry(List<String> inputs, String source, List<String> parents,
                              String operator, Map<String, Object> arguments, Map<String, Object> context) {
        int version = context == null ? 1 : 2;
        List<Object> hashed = new ArrayList<>(List.of(inputs, source, parents, operator, arguments));
        if (context != null) hashed.add(context);
        try {
            byte[] encoded = JSON.writeValueAsBytes(hashed);
            String id = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(encoded));
            return new Entry(version, id, inputs, source, parents, operator, arguments, context);
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The context of a run, from a map holding the adapter fields ({@code adapter},
     * {@code adapter_outputs}, {@code adapter_default_output}, {@code adapter_initial}) and the
     * {@link RunIdentity} fields, either flat or under {@code identity} (as in {@code _info.json}).
     * Missing fields are {@link RunIdentity#UNKNOWN}.
     */
    public static Map<String, Object> context(Map<?, ?> run) {
        Map<Object, Object> flat = new LinkedHashMap<>();
        if (run.get("identity") instanceof Map<?, ?> identity) flat.putAll(identity);
        flat.putAll(run);
        Map<String, Object> c = new TreeMap<>();
        c.put("adapter", String.valueOf(flat.getOrDefault("adapter", RunIdentity.UNKNOWN)));
        c.put("alphabet_sha256", String.valueOf(flat.getOrDefault("alphabet_sha256", RunIdentity.UNKNOWN)));
        String mapping = RunIdentity.UNKNOWN;
        if (flat.get("adapter_outputs") instanceof Map<?, ?> outputs) {
            Map<String, String> sorted = new TreeMap<>();
            outputs.forEach((k, v) -> sorted.put(String.valueOf(k), String.valueOf(v)));
            mapping = sha256(String.valueOf(sorted));
        }
        c.put("output_mapping_sha256", mapping);
        // older runs did not record it: unknown, not a different binding
        c.put("default_output", flat.containsKey("adapter_default_output")
                ? String.valueOf(flat.get("adapter_default_output")) : RunIdentity.UNKNOWN);
        Object initial = flat.get("adapter_initial");
        c.put("initial", initial instanceof Map<?, ?> m ? String.valueOf(new TreeMap<>(m)) : RunIdentity.UNKNOWN);
        String dialect = RunIdentity.UNKNOWN;
        if (flat.get("policy_env") instanceof Map<?, ?> env) {
            Object d = env.get("AUTOSDLS_EP_DIALECT");
            dialect = d == null ? "unset" : String.valueOf(d);
        }
        c.put("ep_dialect", dialect);
        c.put("image_id", String.valueOf(flat.getOrDefault("image_id", RunIdentity.UNKNOWN)));
        c.put("command", String.valueOf(flat.getOrDefault("command", RunIdentity.UNKNOWN)));
        return c;
    }

    /** Field by field; an unknown value on either side is listed, not judged. */
    public static Compatibility compare(Map<String, Object> target, Map<String, Object> recorded) {
        List<String> binding = new ArrayList<>(), build = new ArrayList<>(), unknown = new ArrayList<>();
        for (String k : BINDING_KEYS) diff(k, target, recorded, binding, unknown);
        for (String k : BUILD_KEYS) diff(k, target, recorded, build, unknown);
        return new Compatibility(List.copyOf(binding), List.copyOf(build), List.copyOf(unknown));
    }

    private static void diff(String k, Map<String, Object> target, Map<String, Object> recorded, List<String> into, List<String> unknown) {
        Object a = target.get(k), b = recorded.get(k);
        if (a == null || b == null || RunIdentity.UNKNOWN.equals(a) || RunIdentity.UNKNOWN.equals(b)) unknown.add(k);
        else if (!a.equals(b)) into.add(k + ": " + b + " -> " + a);
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static List<Entry> read(Path file) throws IOException {
        List<Entry> out = new ArrayList<>();
        try (var reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            int number = 0;
            while ((line = reader.readLine()) != null) {
                number++;
                if (line.isBlank()) continue;
                try {
                    Entry e = JSON.readValue(line, Entry.class);
                    if (!entry(e.inputs(), e.source(), e.parents(), e.operator(), e.arguments(), e.context()).id().equals(e.id()))
                        throw new IllegalArgumentException("corpus id does not match contents");
                    out.add(e);
                } catch (RuntimeException | IOException e) {
                    throw new IOException("invalid corpus " + file + ":" + number, e);
                }
            }
        }
        return List.copyOf(out);
    }
}
