package autosdls.core.ltsmin;

import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.core.property.CheckReport;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.Verdict;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.modelchecker.ltsmin.LTSminUtil;
import net.automatalib.modelchecking.Lasso.MealyLasso;
import net.automatalib.word.Word;

/**
 * The LTSmin cross-check of the property checker: every monitor's readout rendering
 * ({@link LtsminClause}) is model-checked by LTSmin on the readout-labelled model and the verdict
 * is set against the tracker DFA's. Agreement is the validation of both; a disagreement is
 * classified, never averaged:
 * <ul>
 *   <li>{@code READOUT_ONLY}: LTSmin sees a violation the tracker cannot — a path after a foreign
 *       forbidden success (DESYNC) or outside the tracker's key scope. A finding, not a bug.</li>
 *   <li>{@code TRACKER_ONLY}: the tracker reports a violation the SUT's own readout contradicts —
 *       a tracker artefact (or a SUT that lies about its state); investigate before reporting.</li>
 * </ul>
 */
public final class LtsminCheck {

    public enum Agreement { AGREE, READOUT_ONLY, TRACKER_ONLY, NOT_RENDERABLE }

    /** One monitor's outcome: LTSmin verdict, its witness (prefix + one loop, base outputs), the clause that failed. */
    public record Result(String monitor, Verdict ltsmin, Verdict tracker, Agreement agreement,
                         String formula, String witness, String note) {}

    /**
     * Points AutomataLib at the LTSmin binaries: explicit path, else {@code $LTSMIN_PATH}, else the
     * Maven download under core/target, else {@code $PATH}. AutomataLib snapshots the system
     * properties the first time any of its classes is used, so this must run before the alphabet or
     * a model is built; when it runs too late the binaries are on disk but not found, and that is
     * reported rather than silently skipped. {@code -Dautomatalib.ltsmin.path=…} at JVM start always works.
     */
    public static String configurePath(String explicit) {
        List<String> candidates = new ArrayList<>();
        if (explicit != null) candidates.add(explicit);
        if (System.getenv("LTSMIN_PATH") != null) candidates.add(System.getenv("LTSMIN_PATH"));
        candidates.add("core/target/ltsmin/v3.0.2/bin");
        candidates.add("target/ltsmin/v3.0.2/bin");
        for (String c : candidates) {
            if (Files.isExecutable(Path.of(c, "etf2lts-mc"))) {
                String abs = Path.of(c).toAbsolutePath().normalize().toString();
                String preset = System.getProperty("automatalib.ltsmin.path");
                if (preset == null || preset.isEmpty()) System.setProperty("automatalib.ltsmin.path", abs);
                LTSminUtil.detectLTSmin();
                if (!LTSminUtil.isInstalled()) {
                    System.err.println("[ltsmin] binaries found at " + abs + " but AutomataLib had already read its settings: "
                            + "start the JVM with -Dautomatalib.ltsmin.path=" + abs + " (or put it on $PATH)");
                }
                return c;
            }
        }
        return null; // rely on $PATH
    }

    public static boolean installed() {
        return LTSminUtil.isInstalled();
    }

    public static String version() {
        return String.valueOf(LTSminUtil.getVersion());
    }

    /**
     * @param catalogue  the monitors (for applicability, names and order)
     * @param clauses    monitor name -> readout clauses
     * @param tracker    the DFA checker's verdicts on the same model (may be empty: no comparison)
     */
    public static <S, T> List<Result> run(MealyMachine<S, String, T, String> model, Collection<String> inputs, StateLabels labels,
                                          Collection<PropertySpec> catalogue, Map<String, List<LtsminClause>> clauses,
                                          CheckReport tracker, PrintStream log) {
        ReadoutLtsmin mc = new ReadoutLtsmin(labels);
        LtsminRenderer r = new LtsminRenderer(model, inputs, labels);
        Set<String> alphabet = Set.copyOf(inputs);
        List<Result> results = new ArrayList<>();
        for (PropertySpec spec : catalogue) {
            String name = spec.monitorName();
            Verdict dfa = tracker == null ? null : tracker.verdict(name);
            List<LtsminClause> cs = clauses.getOrDefault(name, List.of());
            if (!spec.applicable(alphabet)) {
                results.add(new Result(name, Verdict.NOT_APPLICABLE, dfa, agreement(Verdict.NOT_APPLICABLE, dfa), null, null, "not applicable"));
                continue;
            }
            // One LTSmin call PER CLAUSE, not the conjunction of a monitor's clauses: Spot's
            // translation is exponential in the number of `[] (.. -> X ..)` conjuncts (EP-1.e's 32
            // clauses conjoined took 340 s on the 17-state model; one clause takes ~50 ms).
            Set<String> missing = new java.util.LinkedHashSet<>();
            long t0 = System.nanoTime();
            int rendered = 0;
            Verdict v = Verdict.HOLDS;
            String formula = null, witness = null;
            for (LtsminClause c : cs) {
                if (!r.missingMachines(c).isEmpty()) {
                    missing.addAll(r.missingMachines(c));
                    continue;
                }
                String f = r.render(c);
                if (f == null) {
                    continue;
                }
                rendered++;
                MealyLasso<String, String> ce = mc.findCounterExample(model, inputs, f);
                if (ce != null) {
                    v = Verdict.VIOLATED;
                    formula = f;
                    witness = describe(ce, model, labels, r);
                    break;
                }
            }
            if (rendered == 0) {
                String note = missing.isEmpty() ? "no clause with an input of this model" : "no readout for " + missing;
                results.add(new Result(name, Verdict.NOT_APPLICABLE, dfa, Agreement.NOT_RENDERABLE, null, null, note));
                continue;
            }
            String note = missing.isEmpty() ? null : "clauses needing " + missing + " skipped";
            results.add(new Result(name, v, dfa, agreement(v, dfa), formula, witness, note));
            log.printf("[ltsmin] %-10s %-9s %5d ms (%d clauses)%s%n", name, v, (System.nanoTime() - t0) / 1_000_000, rendered,
                       witness == null ? "" : "  " + witness);
        }
        return results;
    }

    static Agreement agreement(Verdict ltsmin, Verdict dfa) {
        if (dfa == null || ltsmin == dfa) return Agreement.AGREE;
        if (ltsmin == Verdict.VIOLATED) return Agreement.READOUT_ONLY;
        if (dfa == Verdict.VIOLATED) return Agreement.TRACKER_ONLY;
        return Agreement.AGREE; // HOLDS vs NOT_APPLICABLE: nothing to compare
    }

    /** {@code [sa=Unkeyed,key=Active] START_SA(SPI_1)/OK [sa=Unkeyed,...] · ... (loop: ...)}: the readout after each step, by walking the model. */
    static <S, T> String describe(MealyLasso<String, String> ce, MealyMachine<S, String, T, String> model, StateLabels labels, LtsminRenderer r) {
        Word<String> ins = ce.getWord();
        Word<String> outs = ce.getOutput();
        int prefix = ce.getPrefix().length();
        int loop = ce.getLoop().length();
        List<S> states = new ArrayList<>(model.getStates());
        S cur = model.getInitialState();
        StringBuilder b = new StringBuilder("[" + r.describeLabels() + "]");
        for (int i = 0; i < prefix + loop && i < ins.length(); i++) {
            if (i == prefix) b.append(" (loop:");
            cur = model.getSuccessor(cur, ins.getSymbol(i));
            b.append(' ').append(ins.getSymbol(i)).append('/').append(outs.getSymbol(i))
             .append(" [").append(labels(labels.of(states.indexOf(cur)), labels.machines())).append(']');
        }
        if (loop > 0) b.append(')');
        return b.toString();
    }

    private static String labels(Map<String, String> m, List<String> machines) {
        return machines.stream().map(k -> k.replace("_lifecycle", "") + "=" + m.getOrDefault(k, "?"))
                .reduce((a, c) -> a + "," + c).orElse("?");
    }

    public static void print(List<Result> results, PrintStream out) {
        out.printf("%-14s %-15s %-15s %s%n", "monitor", "tracker (DFA)", "LTSmin (readout)", "agreement");
        for (Result x : results) {
            out.printf("%-14s %-15s %-15s %s%s%n", x.monitor(), x.tracker() == null ? "-" : x.tracker(), x.ltsmin(),
                       x.agreement(), x.note() == null ? "" : "  (" + x.note() + ")");
            if (x.witness() != null) {
                out.println("               " + x.witness());
            }
        }
        long dis = results.stream().filter(x -> x.agreement() == Agreement.READOUT_ONLY || x.agreement() == Agreement.TRACKER_ONLY).count();
        out.println(dis == 0 ? "all comparable monitors agree" : dis + " disagreement(s)");
    }

    public static Map<String, Object> toJson(List<Result> results) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (Result x : results) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("ltsmin", x.ltsmin().name());
            e.put("tracker", x.tracker() == null ? null : x.tracker().name());
            e.put("agreement", x.agreement().name());
            e.put("formula", x.formula());
            e.put("witness", x.witness());
            e.put("note", x.note());
            m.put(x.monitor(), e);
        }
        return m;
    }
}
