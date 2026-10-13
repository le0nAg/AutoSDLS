package autosdls.core.ltsmin;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.exception.FormatException;
import net.automatalib.modelchecker.ltsmin.LTSminLTLParser;
import net.automatalib.modelchecker.ltsmin.ltl.LTSminLTLIO;

/**
 * {@link LTSminLTLIO} over a Mealy machine whose transitions carry, besides {@code input} and
 * {@code output}, one edge label per tracked machine with the readout of the TARGET state
 * ({@code sa_lifecycle}, {@code key_lifecycle}). Formulas may then say {@code sa_lifecycle == "Keyed"}
 * directly: one atomic proposition per state predicate instead of a disjunction over every
 * output/readout combination that occurs in the model (which is what made Spot's translation
 * explode on the full-alphabet models — the propositions, not the states).
 * <p>
 * Only the ETF writer and the formula check are overridden: LTSmin's trace comes back as an FSM
 * whose extra edge columns AutomataLib's IO parser skips, so the lasso is over the base outputs.
 */
public final class ReadoutLtsmin extends LTSminLTLIO<String, String> {

    private static final Pattern MACHINE_ATOM = Pattern.compile("\\b([A-Za-z_][A-Za-z0-9_]*)\\s*==\\s*\"");

    private final StateLabels labels;

    public ReadoutLtsmin(StateLabels labels) {
        super(false, s -> s, s -> s, 3, 1.0, List.of());
        this.labels = labels;
    }

    public List<String> machines() { return labels.machines(); }

    /** AutomataLib insists on {@code input}/{@code output} atoms; the machine atoms are checked as if they were outputs. */
    @Override
    protected void verifyFormula(String formula) throws FormatException {
        Matcher m = MACHINE_ATOM.matcher(formula);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String reg = m.group(1);
            if (!reg.equals("input") && !reg.equals("output") && !labels.machines().contains(reg)) {
                throw new FormatException("unknown register '" + reg + "' in " + formula);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement((reg.equals("input") ? "input" : "output") + " == \""));
        }
        m.appendTail(sb);
        LTSminLTLParser.requireValidIOFormula(sb.toString());
    }

    /**
     * The default prunes {@code skipOutputs} into a NEW, renumbered CompactMealy before writing;
     * the labels are keyed by the original state order, so the original machine is written
     * (nothing is pruned here: skipOutputs is empty). Found the hard way: with the default, the
     * readouts landed on the wrong states and every verdict looked plausible but was wrong.
     */
    @Override
    public void automaton2ETF(MealyMachine<?, String, ?, String> automaton, Collection<? extends String> inputs, File etf) throws IOException {
        mealy2ETF(automaton, inputs, etf);
    }

    @Override
    public void mealy2ETF(MealyMachine<?, String, ?, String> automaton, Collection<? extends String> inputs, File etf) throws IOException {
        write(automaton, Alphabets.fromCollection(inputs), etf);
    }

    private <S, T> void write(MealyMachine<S, String, T, String> m, Alphabet<String> inputs, File etf) throws IOException {
        List<S> states = new ArrayList<>(m.getStates());
        List<String> machines = labels.machines();
        Map<String, Integer> outputs = new LinkedHashMap<>();
        List<Map<String, Integer>> sorts = new ArrayList<>();
        for (int k = 0; k < machines.size(); k++) sorts.add(new LinkedHashMap<>());
        StringBuilder trans = new StringBuilder();
        for (S s : states) {
            for (String i : inputs) {
                T t = m.getTransition(s, i);
                if (t == null) continue;
                S n = m.getSuccessor(t);
                String o = m.getTransitionOutput(t);
                outputs.computeIfAbsent(o, x -> outputs.size());
                Map<String, String> lab = labels.of(states.indexOf(n));
                trans.append(states.indexOf(s)).append('/').append(states.indexOf(n)).append(' ')
                     .append(inputs.getSymbolIndex(i)).append(' ').append(outputs.get(o));
                for (int k = 0; k < machines.size(); k++) {
                    String v = lab.getOrDefault(machines.get(k), "?");
                    Map<String, Integer> sort = sorts.get(k);
                    sort.computeIfAbsent(v, x -> sort.size());
                    trans.append(' ').append(sort.get(v));
                }
                trans.append('\n');
            }
        }
        try (PrintWriter pw = new PrintWriter(Files.newBufferedWriter(etf.toPath(), StandardCharsets.UTF_8))) {
            pw.println("begin state");
            pw.println("id:id");
            pw.println("end state");
            pw.println("begin edge");
            pw.println("input:input");
            pw.println("output:output");
            for (String mc : machines) pw.println(mc + ":" + mc);
            pw.println("end edge");
            pw.println("begin init");
            pw.println(states.indexOf(m.getInitialState()));
            pw.println("end init");
            // every sort BEFORE the transitions: LTSmin numbers the values of a type on first use,
            // so a sort declared afterwards would be renumbered against the indices written in `trans`
            pw.println("begin sort id");
            for (S s : states) pw.println("\"" + states.indexOf(s) + "\"");
            pw.println("end sort");
            pw.println("begin sort input");
            for (String i : inputs) pw.println("\"" + i + "\"");
            pw.println("end sort");
            pw.println("begin sort output");
            for (String o : outputs.keySet()) pw.println("\"" + o + "\"");
            pw.println("end sort");
            for (int k = 0; k < machines.size(); k++) {
                pw.println("begin sort " + machines.get(k));
                for (String v : sorts.get(k).keySet()) pw.println("\"" + v + "\"");
                pw.println("end sort");
            }
            pw.println("begin trans");
            pw.print(trans);
            pw.println("end trans");
        }
    }
}
