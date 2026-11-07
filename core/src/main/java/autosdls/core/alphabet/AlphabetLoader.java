package autosdls.core.alphabet;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.yaml.snakeyaml.Yaml;

/**
 * Two sources, one result:
 * <ul>
 *   <li>{@code alphabet.yaml} — {@code inputs:}, {@code outputs:}, {@code states:}, optional
 *       {@code batches:}. The minimal form; no provenance required.</li>
 *   <li>{@code alphabet.json} — the provenance-rich design artifact produced by the spec
 *       pipeline ({@code inputs} + {@code candidates}, {@code outputs}, {@code batches}). Batch
 *       names are the number, plus the {@code A0}-style code or the {@code B} letter from the
 *       batch name.</li>
 * </ul>
 */
public final class AlphabetLoader {

    private static final Pattern BATCH_CODE = Pattern.compile("\\b([A-DQ]\\d+)\\b");
    private static final Pattern ALPHABET_LETTER = Pattern.compile("Alphabet ([A-D])\\b");

    private AlphabetLoader() {}

    public static LearnAlphabet load(Path file) throws IOException {
        String name = file.getFileName().toString().toLowerCase();
        if (name.endsWith(".yaml") || name.endsWith(".yml")) {
            return fromYaml(file);
        }
        if (name.endsWith(".json")) {
            return fromJson(file);
        }
        throw new IllegalArgumentException("alphabet file must be .yaml or .json: " + file);
    }

    @SuppressWarnings("unchecked")
    static LearnAlphabet fromYaml(Path file) throws IOException {
        Map<String, Object> y;
        try (InputStream is = Files.newInputStream(file)) {
            y = new Yaml().load(is);
        }
        if (y == null || !(y.get("inputs") instanceof List)) {
            throw new IllegalArgumentException(file + ": 'inputs' list is required");
        }
        List<String> inputs = strings((List<Object>) y.get("inputs"));
        List<String> outputs = y.get("outputs") instanceof List<?> l ? strings((List<Object>) l) : List.of();
        List<String> states = y.get("states") instanceof List<?> l ? strings((List<Object>) l) : List.of();
        Map<String, List<String>> batches = new LinkedHashMap<>();
        if (y.get("batches") instanceof Map<?, ?> bm) {
            for (Map.Entry<?, ?> e : bm.entrySet()) {
                List<String> syms = strings((List<Object>) e.getValue());
                for (String s : syms) {
                    if (!inputs.contains(s)) {
                        throw new IllegalArgumentException(file + ": batch '" + e.getKey() + "' names '" + s + "' which is not in inputs");
                    }
                }
                batches.put(e.getKey().toString(), syms);
            }
        }
        return new LearnAlphabet(inputs, outputs, states, batches, Map.of());
    }

    static LearnAlphabet fromJson(Path file) throws IOException {
        JsonNode root = new ObjectMapper().readTree(file.toFile());
        List<String> inputs = new ArrayList<>();
        Map<String, Map<String, Object>> prov = new LinkedHashMap<>();
        for (String section : new String[] {"inputs", "candidates"}) {
            for (JsonNode n : root.path(section)) {
                String sym = n.path("symbol").asText();
                inputs.add(sym);
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("section", section);
                for (String k : new String[] {"message_type", "variant", "confidence", "expected_outputs", "provenance", "mutation_rule"}) {
                    if (n.has(k)) {
                        p.put(k, new ObjectMapper().convertValue(n.get(k), Object.class));
                    }
                }
                prov.put(sym, p);
            }
        }
        List<String> outputs = new ArrayList<>();
        for (JsonNode n : root.path("outputs")) {
            outputs.add(n.isTextual() ? n.asText() : n.path("symbol").asText());
        }
        Map<String, List<String>> batches = new LinkedHashMap<>();
        for (JsonNode b : root.path("batches")) {
            List<String> syms = new ArrayList<>();
            b.path("symbols").forEach(s -> syms.add(s.asText()));
            batches.put(String.valueOf(b.path("batch").asInt()), syms);
            // "Alphabet A / A1 - ..." -> "A1"; "Alphabet B - Key Management" -> "B"
            String bname = b.path("name").asText();
            Matcher m = BATCH_CODE.matcher(bname);
            if (m.find()) {
                batches.put(m.group(1), syms);
            } else if ((m = ALPHABET_LETTER.matcher(bname)).find()) {
                batches.put(m.group(1), syms);
            }
        }
        // State names come from the reference FSM, not the alphabet; a JSON alphabet has none.
        return new LearnAlphabet(inputs, outputs, List.of(), batches, prov);
    }

    private static List<String> strings(List<Object> l) {
        List<String> out = new ArrayList<>(l.size());
        for (Object o : l) {
            out.add(o.toString());
        }
        return out;
    }
}
