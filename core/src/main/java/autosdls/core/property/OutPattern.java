package autosdls.core.property;

/**
 * The {@code out} field of a property transition ({@code catalogue/properties/README.md},
 * "Semantics"): an exact output symbol, {@code !SYM} (anything but SYM) or {@code *} (anything).
 */
public sealed interface OutPattern {

    boolean matches(String output);

    /** The spelling used in the YAML, for witness edges and diffs against the Python checker. */
    String spec();

    static OutPattern parse(String s) {
        if ("*".equals(s)) {
            return Any.INSTANCE;
        }
        if (s.startsWith("!")) {
            return new Not(s.substring(1));
        }
        return new Exact(s);
    }

    enum Any implements OutPattern {
        INSTANCE;

        @Override public boolean matches(String output) { return true; }
        @Override public String spec() { return "*"; }
        @Override public String toString() { return "*"; }
    }

    record Not(String symbol) implements OutPattern {
        @Override public boolean matches(String output) { return !symbol.equals(output); }
        @Override public String spec() { return "!" + symbol; }
        @Override public String toString() { return spec(); }
    }

    record Exact(String symbol) implements OutPattern {
        @Override public boolean matches(String output) { return symbol.equals(output); }
        @Override public String spec() { return symbol; }
        @Override public String toString() { return symbol; }
    }
}
