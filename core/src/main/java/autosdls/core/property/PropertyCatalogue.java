package autosdls.core.property;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.yaml.snakeyaml.Yaml;

/**
 * Loads {@code catalogue/properties/*.yaml} into monitors. File order is lexicographic (as
 * {@code scripts/check-properties.py} does with {@code sorted(glob)}), variants in file order
 * ({@code r} before {@code e}); {@link #twoPassOrder} puts every non-effect monitor before the
 * effect monitors, which is the order the {@code unless_violated} rule needs.
 */
public final class PropertyCatalogue {

    private PropertyCatalogue() {}

    public static List<PropertySpec> load(Path dir) throws IOException {
        if (!Files.isDirectory(dir)) {
            // relative default (config/run.yaml): the usual cause is running outside the repo root
            throw new IOException("property catalogue not found at " + dir.toAbsolutePath()
                    + " (run from the AutoSDLS repository root or pass --properties)");
        }
        List<Path> files;
        try (Stream<Path> s = Files.list(dir)) {
            files = s.filter(p -> p.getFileName().toString().endsWith(".yaml")).sorted().toList();
        }
        if (files.isEmpty()) {
            throw new IOException("no property files (*.yaml) in " + dir);
        }
        List<PropertySpec> out = new ArrayList<>();
        for (Path f : files) {
            try (InputStream is = Files.newInputStream(f)) {
                Map<String, Object> y = new Yaml().load(is);
                out.addAll(parse(y, f.getFileName().toString()));
            } catch (RuntimeException e) {
                throw new IOException("malformed property file " + f + ": " + e.getMessage(), e);
            }
        }
        return List.copyOf(out);
    }

    /** All monitors of one property file: one per variant, or one for the property itself. */
    @SuppressWarnings("unchecked")
    public static List<PropertySpec> parse(Map<String, Object> y, String source) {
        String id = str(y, "id", source);
        Object variants = y.get("variants");
        if (variants == null) {
            return List.of(one(y, y, id, id, null, source));
        }
        List<PropertySpec> out = new ArrayList<>();
        for (Map.Entry<String, Object> e : ((Map<String, Object>) variants).entrySet()) {
            Map<String, Object> v = (Map<String, Object>) e.getValue();
            out.add(one(y, v, id, id + "." + e.getKey(), e.getKey(), source));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static PropertySpec one(Map<String, Object> prop, Map<String, Object> variant,
                                    String id, String monitorName, String variantName, String source) {
        Map<String, Object> dfa = (Map<String, Object>) variant.get("dfa");
        if (dfa == null) {
            throw new IllegalArgumentException(monitorName + ": missing 'dfa'");
        }
        Map<String, Object> alphabet = (Map<String, Object>) dfa.get("alphabet");
        List<String> inputs = strings(alphabet.get("inputs"));
        // Python: req = set(alphabet.get('requires', alphabet['inputs']))
        List<String> requires = alphabet.get("requires") != null ? strings(alphabet.get("requires")) : inputs;
        List<PropertySpec.Transition> transitions = new ArrayList<>();
        for (Object o : (List<Object>) dfa.get("transitions")) {
            Map<String, Object> t = (Map<String, Object>) o;
            transitions.add(new PropertySpec.Transition(
                    String.valueOf(t.get("from")), String.valueOf(t.get("in")),
                    OutPattern.parse(String.valueOf(t.get("out"))), String.valueOf(t.get("to")),
                    t.get("unless_violated") == null ? null : String.valueOf(t.get("unless_violated"))));
        }
        String title = variantName == null ? str(prop, "title", source)
                : str(prop, "title", source) + " (" + String.valueOf(variant.getOrDefault("title", variantName)) + ")";
        return new PropertySpec(
                monitorName, id, variantName, title,
                String.valueOf(prop.get("class")), String.valueOf(prop.get("machine")),
                strings(prop.get("spec_ref")),
                String.valueOf(variant.getOrDefault("nl", prop.get("nl"))),
                variant.get("ltl") == null ? null : String.valueOf(variant.get("ltl")),
                inputs, requires,
                strings(dfa.get("states")),
                String.valueOf(dfa.get("initial")),
                String.valueOf(dfa.getOrDefault("bad", PropertySpec.BAD)),
                List.copyOf(transitions));
    }

    /** Non-effect monitors first (pass 1), then the {@code .e} monitors (pass 2), stable otherwise. */
    public static List<PropertySpec> twoPassOrder(Collection<PropertySpec> monitors) {
        List<PropertySpec> out = new ArrayList<>();
        monitors.stream().filter(m -> !m.isEffectVariant()).forEach(out::add);
        monitors.stream().filter(PropertySpec::isEffectVariant).forEach(out::add);
        return out;
    }

    private static String str(Map<String, Object> y, String key, String source) {
        Object v = y.get(key);
        if (v == null) {
            throw new IllegalArgumentException(source + ": missing '" + key + "'");
        }
        return v.toString();
    }

    private static List<String> strings(Object o) {
        if (o == null) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (Object x : (List<?>) o) {
            out.add(String.valueOf(x));
        }
        return List.copyOf(out);
    }
}
