package autosdls.core.validate;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import autosdls.core.config.RunConfig;
import autosdls.core.report.RunIdentity;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.serialization.dot.GraphDOT;

/** Reference fixtures (the 1.a blind spots) and frozen candidates written as run artifacts. */
final class Models {

    private Models() {}

    /** {@code n} states (0 initial); every transition not listed is an {@code OK} self-loop. */
    static CompactMealy<String, String> mealy(List<String> inputs, int n, Object[]... transitions) {
        var m = new CompactMealy<String, String>(Alphabets.fromList(inputs));
        m.addInitialState();
        for (int i = 1; i < n; i++) m.addState();
        for (Object[] t : transitions) m.addTransition((Integer) t[0], (String) t[1], (Integer) t[2], (String) t[3]);
        for (int s = 0; s < n; s++) {
            for (String i : inputs) {
                if (m.getTransition(s, i) == null) m.addTransition(s, i, s, "OK");
            }
        }
        return m;
    }

    static Object[] t(int from, String input, int to, String output) {
        return new Object[] {from, input, to, output};
    }

    static List<String> distractors(List<String> core, int n) {
        List<String> out = new ArrayList<>(core);
        for (int i = 1; i <= n; i++) out.add(String.format("d%02d", i));
        return out;
    }

    /** {@code probe} answers {@code ERROR} after eight {@code tick}. */
    static CompactMealy<String, String> hiddenCounter(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i <= 8; i++) {
            ts.add(t(i, "tick", Math.min(i + 1, 8), "OK"));
            ts.add(t(i, "probe", i, i == 8 ? "ERROR" : "OK"));
        }
        return mealy(inputs, 9, ts.toArray(Object[][]::new));
    }

    /** {@code b} answers {@code ERR} only right after {@code x·a}. */
    static CompactMealy<String, String> pairInteraction(List<String> inputs) {
        return mealy(inputs, 3, t(0, "x", 1, "OK"), t(1, "a", 2, "OK"), t(2, "b", 2, "ERR"));
    }

    /** {@code (a·b)^3} arms a counter; {@code p} then answers {@code ERR}. */
    static CompactMealy<String, String> cycleCounter(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int k = 0; k <= 3; k++) {
            int idle = 2 * k;
            int armed = 2 * k + 1;
            ts.add(t(idle, "a", armed, "OK"));
            ts.add(t(armed, "b", 2 * Math.min(k + 1, 3), "OK"));
            ts.add(t(armed, "p", idle, k == 3 ? "ERR" : "OK"));
            ts.add(t(idle, "p", idle, k == 3 ? "ERR" : "OK"));
        }
        return mealy(inputs, 8, ts.toArray(Object[][]::new));
    }

    /** {@code p} answers {@code ERR} only after exactly seven {@code t}. */
    static CompactMealy<String, String> seventh(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i < 8; i++) ts.add(t(i, "t", i + 1, "OK"));
        ts.add(t(7, "p", 7, "ERR"));
        return mealy(inputs, 9, ts.toArray(Object[][]::new));
    }

    /** After {@code a}, any input arms state 2 where everything answers {@code ERR}: a two-step suffix. */
    static CompactMealy<String, String> prepareThenProbe(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        ts.add(t(0, "a", 1, "OK"));
        for (String i : inputs) {
            ts.add(t(1, i, 2, "OK"));
            ts.add(t(2, i, 2, "ERR"));
        }
        return mealy(inputs, 3, ts.toArray(Object[][]::new));
    }

    /** {@code a} and {@code b} both answer OK, but only after {@code b} does {@code c} answer ERR. */
    static CompactMealy<String, String> mergedHistory(List<String> inputs) {
        return mealy(inputs, 3, t(0, "a", 1, "OK"), t(0, "b", 2, "OK"), t(2, "c", 2, "ERR"));
    }

    /** The settings of a fast but complete validation for these small fixtures. */
    static RunConfig.Validation settings() {
        RunConfig.Validation v = new RunConfig.Validation();
        v.totalSymbols = 400_000;
        v.preflightSymbols = 20_000;
        return v;
    }

    /** Writes {@code m} as {@code <dir>/<name>.dot} with a matching {@code _info.json}; returns the scope. */
    static ValidationScope frozen(Path dir, String name, CompactMealy<String, String> m, Map<String, Object> extraInfo)
            throws IOException {
        Files.createDirectories(dir);
        Path dot = dir.resolve(name + ".dot");
        try (var w = Files.newBufferedWriter(dot)) {
            GraphDOT.write(m, m.getInputAlphabet(), w);
        }
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("inputs", List.copyOf(m.getInputAlphabet()));
        info.put("adapter", "sim");
        info.put("adapter_outputs", Map.of("0", "OK", "1", "ERR"));
        info.put("evidence_consistent", true);
        info.putAll(extraInfo);
        new com.fasterxml.jackson.databind.ObjectMapper().writeValue(dir.resolve(name + "_info.json").toFile(), info);
        return ValidationScope.load(dot, null);
    }

    static String hash(Path p) throws IOException {
        return RunIdentity.sha256(p);
    }
}
