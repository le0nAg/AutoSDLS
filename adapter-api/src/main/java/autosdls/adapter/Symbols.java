package autosdls.adapter;

/** Wire encoding of abstract symbols ({@code PROTOCOL.md §3}). */
public final class Symbols {

    /** {@code "REKEY_SA(SPI_1, KEY_A)"} -> {@code "REKEY_SA(SPI_1,KEY_A)"}. */
    public static String toWire(String symbol) {
        return symbol.replaceAll("\\s+", "");
    }

    /** Base name without parameters: {@code "START_SA(SPI_1)"} -> {@code "START_SA"}. */
    public static String baseName(String symbol) {
        int open = symbol.indexOf('(');
        return open < 0 ? symbol : symbol.substring(0, open);
    }

    private Symbols() {}
}
