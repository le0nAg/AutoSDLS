package autosdls.adapter;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.yaml.snakeyaml.Yaml;

/**
 * {@code adapter.yaml} ({@code PROTOCOL.md §5}): how to start the adapter and how its raw status
 * codes map onto the shared abstract output alphabet. Declarative on purpose — the mapping is
 * part of the published result, so it must be data a reviewer can read, not code.
 */
public final class AdapterDescriptor {

    public static final String FILE_NAME = "adapter.yaml";

    /** Abstract outputs that exist for every adapter, independent of its table. */
    public static final String OUT_NO_RESPONSE = "NO_RESPONSE";
    public static final String OUT_REFUSED = "REFUSED";

    private final Path dir;
    private final String name;
    private final int protocol;
    private final List<String> command;
    private final Map<Integer, String> codeToOutput;
    private final String defaultOutput;
    private final Set<Integer> fatalCodes;
    private final boolean observe;
    private final Map<String, String> initialStates;
    private final Map<String, Readout> readouts;
    private final List<String> stateReadout;
    private final List<Invariant> invariants;
    private final Timeouts timeouts;

    /**
     * One OBSERVE field that names a tracked machine's state ({@code adapter.yaml readout:}):
     * {@code field} is the {@code k} of an {@code FSR k=v} pair, {@code values} maps its raw value to the
     * catalogue's state name. A labelling oracle, never part of the alphabet (PROTOCOL.md §2, §4 rule 3).
     */
    public record Readout(String field, Map<String, String> values) {
        public String stateOf(Map<String, String> observed) {
            String raw = observed.get(field);
            return raw == null ? null : values.get(raw);
        }
    }

    /**
     * One adapter-declared sanity invariant over OBSERVE fields ({@code adapter.yaml invariants:}).
     * Deliberately typed templates, not an expression language — like the output table, these are
     * part of the published result and must stay data a reviewer can read:
     * <ul>
     * <li>{@code bound} — {@code field <= limit} on every readout ({@code fields[0]}, {@code limit});
     * <li>{@code conservation} — {@code fields[0] + fields[1] == value} on every readout;
     * <li>{@code monotone} — {@code fields[0]} moves one way within a query ({@code direction}
     *     {@code down|up}); the per-query previous value, so a RESET that restores is fine;
     * <li>{@code reset_equals} — {@code fields[0]} equals the first post-RESET value this process
     *     observed, after every RESET (reset soundness).
     * </ul>
     * These are the adapter's sanity claims about observable state; spec conformance stays in the
     * property catalogue. A field absent or non-numeric on a readout leaves its templates
     * un-evaluated (the catalogue's NOT_APPLICABLE convention).
     */
    public record Invariant(String id, String template, List<String> fields, String direction,
                            long limit, long value, String message) {
    }

    private AdapterDescriptor(Path dir, String name, int protocol, List<String> command,
                              Map<Integer, String> codeToOutput, String defaultOutput,
                              Set<Integer> fatalCodes, boolean observe, Map<String, String> initialStates,
                              Map<String, Readout> readouts, List<String> stateReadout,
                              List<Invariant> invariants, Timeouts timeouts) {
        this.dir = dir;
        this.name = name;
        this.protocol = protocol;
        this.command = command;
        this.codeToOutput = codeToOutput;
        this.defaultOutput = defaultOutput;
        this.fatalCodes = fatalCodes;
        this.observe = observe;
        this.initialStates = initialStates;
        this.readouts = readouts;
        this.stateReadout = stateReadout;
        this.invariants = invariants;
        this.timeouts = timeouts;
    }

    /** Loads {@code <adapterDir>/adapter.yaml}. Relative command paths resolve against the adapter dir. */
    public static AdapterDescriptor load(Path adapterDir) throws IOException {
        Path file = adapterDir.resolve(FILE_NAME);
        try (InputStream is = Files.newInputStream(file)) {
            return parse(adapterDir, new Yaml().load(is));
        }
    }

    @SuppressWarnings("unchecked")
    static AdapterDescriptor parse(Path dir, Map<String, Object> y) {
        if (y == null) {
            throw new AdapterException(FILE_NAME + " is empty");
        }
        String name = required(y, "name").toString();
        int protocol = ((Number) required(y, "protocol")).intValue();
        List<String> command = new ArrayList<>();
        for (Object o : (List<Object>) required(y, "command")) {
            command.add(o.toString());
        }
        if (command.isEmpty()) {
            throw new AdapterException(FILE_NAME + ": 'command' must not be empty");
        }

        Map<Integer, String> codeToOutput = new LinkedHashMap<>();
        Map<String, Object> outputs = (Map<String, Object>) required(y, "outputs");
        for (Map.Entry<String, Object> e : outputs.entrySet()) {
            for (Object code : (List<Object>) e.getValue()) {
                int c = ((Number) code).intValue();
                String prev = codeToOutput.put(c, e.getKey());
                if (prev != null) {
                    throw new AdapterException(FILE_NAME + ": status " + c + " mapped to both " + prev + " and " + e.getKey());
                }
            }
        }
        String defaultOutput = required(y, "default").toString();

        Set<Integer> fatal = new java.util.LinkedHashSet<>();
        Object f = y.get("fatal");
        if (f != null) {
            for (Object code : (List<Object>) f) {
                fatal.add(((Number) code).intValue());
            }
        }
        boolean observe = "fsr".equals(String.valueOf(y.getOrDefault("observe", "none")));

        Map<String, String> initial = new LinkedHashMap<>();
        Object init = y.get("initial");
        if (init != null) {
            if (!(init instanceof Map<?, ?> m)) {
                throw new AdapterException(FILE_NAME + ": 'initial' must be a map machine -> state");
            }
            for (Map.Entry<?, ?> e : m.entrySet()) {
                initial.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
            }
        }

        Map<String, Readout> readouts = new LinkedHashMap<>();
        Object ro = y.get("readout");
        if (ro != null) {
            if (!(ro instanceof Map<?, ?> rm)) {
                throw new AdapterException(FILE_NAME + ": 'readout' must be a map machine -> {field, values}");
            }
            for (Map.Entry<?, ?> e : rm.entrySet()) {
                if (!(e.getValue() instanceof Map<?, ?> spec) || !(spec.get("values") instanceof Map<?, ?> vals)
                        || spec.get("field") == null) {
                    throw new AdapterException(FILE_NAME + ": readout '" + e.getKey() + "' needs 'field' and a 'values' map");
                }
                Map<String, String> values = new LinkedHashMap<>();
                vals.forEach((k, v) -> values.put(String.valueOf(k), String.valueOf(v)));
                readouts.put(String.valueOf(e.getKey()), new Readout(String.valueOf(spec.get("field")), Map.copyOf(values)));
            }
            if (!observe) {
                throw new AdapterException(FILE_NAME + ": 'readout' needs 'observe: fsr'");
            }
        }
        List<String> stateReadout = new ArrayList<>();
        Object sr = y.get("state_readout");
        if (sr != null) {
            if (!(sr instanceof List<?> l) || !observe) {
                throw new AdapterException(FILE_NAME + ": 'state_readout' must be a list of OBSERVE fields and needs 'observe: fsr'");
            }
            l.forEach(o -> stateReadout.add(String.valueOf(o)));
        }
        List<Invariant> invariants = new ArrayList<>();
        Object iv = y.get("invariants");
        if (iv != null) {
            if (!(iv instanceof List<?> il) || !observe) {
                throw new AdapterException(FILE_NAME + ": 'invariants' must be a list of typed templates and needs 'observe: fsr'");
            }
            for (Object o : il) {
                if (!(o instanceof Map<?, ?> im)) {
                    throw new AdapterException(FILE_NAME + ": each invariant must be a map of template fields");
                }
                invariants.add(parseInvariant(im));
            }
        }
        Timeouts timeouts = Timeouts.UNBOUNDED;
        Object to = y.get("timeouts");
        if (to != null) {
            if (!(to instanceof Map<?, ?> tm)) {
                throw new AdapterException(FILE_NAME + ": 'timeouts' must be a map {startup_ms, request_ms, shutdown_ms}");
            }
            timeouts = new Timeouts(millis(tm, "startup_ms"), millis(tm, "request_ms"), millis(tm, "shutdown_ms"));
        }
        return new AdapterDescriptor(dir, name, protocol, List.copyOf(command),
                Map.copyOf(codeToOutput), defaultOutput, Set.copyOf(fatal), observe, Map.copyOf(initial),
                Map.copyOf(readouts), List.copyOf(stateReadout), List.copyOf(invariants), timeouts);
    }

    private static Invariant parseInvariant(Map<?, ?> m) {
        if (m.get("id") == null || m.get("template") == null) {
            throw new AdapterException(FILE_NAME + ": each invariant needs 'id' and 'template'");
        }
        String id = String.valueOf(m.get("id"));
        String where = FILE_NAME + ": invariant '" + id + "'";
        String template = String.valueOf(m.get("template"));
        List<String> fields = new ArrayList<>();
        Object fs = m.get("fields");
        if (fs == null && m.get("field") != null) {
            fs = List.of(m.get("field"));
        }
        if (fs instanceof List<?> fl) {
            fl.forEach(x -> fields.add(String.valueOf(x)));
        }
        String direction = m.get("direction") == null ? null : String.valueOf(m.get("direction"));
        String message = m.get("message") == null ? "" : String.valueOf(m.get("message"));
        switch (template) {
            case "bound" -> {
                if (fields.size() != 1 || m.get("limit") == null) {
                    throw new AdapterException(where + ": 'bound' needs one field and a numeric 'limit'");
                }
                return new Invariant(id, template, List.copyOf(fields), null, longValue(m.get("limit")), 0, message);
            }
            case "conservation" -> {
                if (fields.size() != 2 || m.get("value") == null) {
                    throw new AdapterException(where + ": 'conservation' needs two fields and a numeric 'value'");
                }
                return new Invariant(id, template, List.copyOf(fields), null, 0, longValue(m.get("value")), message);
            }
            case "monotone" -> {
                if (fields.size() != 1 || !"down".equals(direction) && !"up".equals(direction)) {
                    throw new AdapterException(where + ": 'monotone' needs one field and direction down|up");
                }
                return new Invariant(id, template, List.copyOf(fields), direction, 0, 0, message);
            }
            case "reset_equals" -> {
                if (fields.size() != 1) {
                    throw new AdapterException(where + ": 'reset_equals' needs one field");
                }
                return new Invariant(id, template, List.copyOf(fields), null, 0, 0, message);
            }
            default -> throw new AdapterException(where + ": unknown template '" + template
                    + "' (bound | conservation | monotone | reset_equals)");
        }
    }

    private static long longValue(Object v) {
        if (!(v instanceof Number n)) {
            throw new AdapterException(FILE_NAME + ": invariant limit/value must be numeric");
        }
        return n.longValue();
    }

    private static long millis(Map<?, ?> m, String key) {
        Object v = m.get(key);
        if (v == null) {
            return 0;
        }
        if (!(v instanceof Number n)) {
            throw new AdapterException(FILE_NAME + ": timeouts." + key + " must be a number of milliseconds");
        }
        return n.longValue();
    }

    private static Object required(Map<String, Object> y, String key) {
        Object v = y.get(key);
        if (v == null) {
            throw new AdapterException(FILE_NAME + ": missing '" + key + "'");
        }
        return v;
    }

    /**
     * Every abstract output this table can emit must be in the run's output alphabet — a model
     * over an alphabet the table does not speak is meaningless.
     */
    public void validateAgainst(Collection<String> outputAlphabet) {
        List<String> unknown = new ArrayList<>();
        for (String o : codeToOutput.values()) {
            if (!outputAlphabet.contains(o) && !unknown.contains(o)) {
                unknown.add(o);
            }
        }
        if (!outputAlphabet.contains(defaultOutput)) {
            unknown.add(defaultOutput);
        }
        if (!unknown.isEmpty()) {
            throw new AdapterException(FILE_NAME + " maps to outputs not in the alphabet: " + unknown);
        }
    }

    /** Raw status code -> abstract output. Throws for a code declared fatal. */
    public String mapStatus(int code) {
        if (fatalCodes.contains(code)) {
            throw new AdapterException("adapter '" + name + "' returned fatal status " + code
                    + " (declared in " + FILE_NAME + " 'fatal:')");
        }
        return codeToOutput.getOrDefault(code, defaultOutput);
    }

    /**
     * Starts the adapter process this descriptor describes. A relative executable that exists
     * under the adapter directory (e.g. {@code ./harness/sdls-harness}) is resolved against it,
     * so the descriptor works from any working directory.
     */
    public LineProtocolAdapter open() {
        List<String> cmd = new ArrayList<>(command);
        Path exe = Path.of(cmd.get(0));
        if (!exe.isAbsolute() && dir != null && Files.exists(dir.resolve(exe))) {
            cmd.set(0, dir.resolve(exe).toAbsolutePath().normalize().toString());
        }
        return new LineProtocolAdapter(cmd, name, timeouts);
    }

    /** Per-interaction transport limits from {@code adapter.yaml timeouts:} ({@link Timeouts#UNBOUNDED} if none). */
    public Timeouts timeouts() { return timeouts; }

    public Path dir() { return dir; }
    public String name() { return name; }
    public int protocol() { return protocol; }
    public List<String> command() { return command; }
    public Map<Integer, String> codeToOutput() { return codeToOutput; }
    public String defaultOutput() { return defaultOutput; }
    public Set<Integer> fatalCodes() { return fatalCodes; }
    public boolean observe() { return observe; }

    /**
     * The lifecycle state {@code RESET} leaves each tracked machine in, keyed by the property
     * catalogue's {@code machine} name (e.g. {@code sa_lifecycle -> Unkeyed}). The standard's
     * initial states are the default; an adapter whose SUT pre-loads an SA or a key declares it
     * here so the property trackers start where the SUT does. Empty when not declared.
     */
    public Map<String, String> initialStates() { return initialStates; }

    /** {@code machine -> readout}: which OBSERVE field names that machine's state; empty if undeclared. */
    public Map<String, Readout> readouts() { return readouts; }

    /** The OBSERVE fields that form the adapter's state observation for sound black-box checking
     * ({@code state_readout:}); empty = every field. Equal values on these fields are taken to be
     * equal implementation states: the adapter's claim, which the core checks against the model
     * but cannot prove. */
    public List<String> stateReadout() { return stateReadout; }

    /** The adapter-declared sanity invariants ({@code invariants:}); empty if undeclared. */
    public List<Invariant> invariants() { return invariants; }

    /** Parses an {@code FSR k=v k=v ...} OBSERVE line into its pairs; empty for {@code UNSUPPORTED}. */
    public static Map<String, String> parseObserve(String line) {
        Map<String, String> m = new LinkedHashMap<>();
        if (line == null || !line.startsWith("FSR")) {
            return m;
        }
        for (String tok : line.substring(3).trim().split("\\s+")) {
            int eq = tok.indexOf('=');
            if (eq > 0) {
                m.put(tok.substring(0, eq), tok.substring(eq + 1));
            }
        }
        return m;
    }
}
