package autosdls.core.discover;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Supplier;
import java.util.stream.IntStream;
import autosdls.core.explore.ReferenceModels;
import autosdls.core.property.PropertySpec;
import autosdls.core.report.ModelIO;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;

/**
 * Alternatives to a source model M (notes/improvements.md item 4, after Aichernig and Tappler):
 * a changed transition output, a redirected transition, and a state split along one incoming
 * transition whose copy answers one input differently. A mutant is only a test objective: the
 * word separating it from M runs fresh on the SUT and is never answered by M or the mutant.
 * Words that separate more of the generated alternatives come first. A high mutation score is
 * not implementation coverage, and equivalent mutants yield no test.
 */
final class DiscoveryModelMutants {
    private record Mutant(String kind, Map<String, Object> args, CompactMealy<String, String> model) {}

    /** @param mutants generated (at most the bound), {@code equivalent} of them separated by no word */
    record Result(List<DiscoveryCorpus.Entry> words, int mutants, int equivalent) {
        Map<String, Object> toJson() { return Map.of("mutants", mutants, "equivalent", equivalent, "words", words.size()); }
    }

    private DiscoveryModelMutants() {}

    /** @param outputs the target's outputs; with M's own, the answers a mutant may substitute (sinks excluded) */
    static Result words(DiscoverySources.Source source, Set<String> outputs, int max, String provenance, Map<String, Object> context) {
        CompactMealy<String, String> m = source.model();
        List<String> inputs = source.inputs();
        Set<String> answers = new TreeSet<>(outputs);
        transitions(m, inputs).forEach(t -> answers.add(t.output));
        answers.removeIf(PropertySpec::isLostOutput);
        List<String> produced = List.copyOf(answers);
        List<Mutant> mutants = new ArrayList<>();
        Iterator<Supplier<Mutant>> all = DiscoveryMutations.roundRobin(List.of(
                outputs(m, inputs, produced), redirects(m, inputs), splits(m, inputs, produced)));
        while (mutants.size() < max && all.hasNext()) mutants.add(all.next().get());

        Map<List<String>, Mutant> first = new LinkedHashMap<>();
        int equivalent = 0;
        for (Mutant mutant : mutants) {
            Word<String> w = ModelIO.separatingWord(m, mutant.model(), inputs);
            if (w == null) equivalent++;
            else first.putIfAbsent(w.asList(), mutant);
        }
        Map<List<String>, Integer> killed = new LinkedHashMap<>();
        for (List<String> word : first.keySet()) {
            List<String> expected = ReferenceModels.predict(m, inputs, word);
            killed.put(word, (int) mutants.stream().filter(x -> {
                List<String> alternative = ReferenceModels.predict(x.model(), inputs, word);
                return alternative != null && !alternative.equals(expected);
            }).count());
        }
        List<DiscoveryCorpus.Entry> words = first.keySet().stream()
                .sorted(Comparator.comparing((List<String> w) -> -killed.get(w)).thenComparing(List::size))
                .map(w -> {
                    Mutant x = first.get(w);
                    Map<String, Object> args = new LinkedHashMap<>(x.args());
                    args.put("kind", x.kind());
                    args.put("mutants_killed", killed.get(w));
                    return DiscoveryCorpus.entry(w, provenance, List.of(), "model_mutant", args, context);
                }).toList();
        return new Result(words, mutants.size(), equivalent);
    }

    /** One transition answers with another output. */
    private static Iterator<Supplier<Mutant>> outputs(CompactMealy<String, String> m, List<String> inputs, List<String> produced) {
        return transitions(m, inputs).stream().flatMap(t -> produced.stream().filter(o -> !o.equals(t.output))
                .map(o -> (Supplier<Mutant>) () -> {
                    var x = copy(m, inputs, 0);
                    x.setTransition(t.state, t.input, t.successor, o);
                    return new Mutant("output", Map.of("state", t.state, "input", t.input, "output", o), x);
                })).iterator();
    }

    /** One transition keeps its output and leads to another state. */
    private static Iterator<Supplier<Mutant>> redirects(CompactMealy<String, String> m, List<String> inputs) {
        return transitions(m, inputs).stream().flatMap(t -> IntStream.range(0, m.size()).filter(q -> q != t.successor).boxed()
                .map(q -> (Supplier<Mutant>) () -> {
                    var x = copy(m, inputs, 0);
                    x.setTransition(t.state, t.input, (int) q, t.output);
                    return new Mutant("redirect", Map.of("state", t.state, "input", t.input, "target", q), x);
                })).iterator();
    }

    /**
     * Histories M merges into state s have different futures: a copy s′ of s receives one incoming
     * transition and answers one input with another output.
     */
    private static Iterator<Supplier<Mutant>> splits(CompactMealy<String, String> m, List<String> inputs, List<String> produced) {
        return transitions(m, inputs).stream().flatMap(in -> inputs.stream()
                .filter(j -> m.getTransition(in.successor, j) != null).flatMap(j -> {
            String original = m.getOutput(in.successor, j);
            return produced.stream().filter(o -> !o.equals(original)).map(o -> (Supplier<Mutant>) () -> {
                var x = copy(m, inputs, 1);
                int split = m.size();
                for (String i : inputs) {
                    var t = m.getTransition(in.successor, i);
                    if (t != null) x.setTransition(split, i, (int) m.getSuccessor(t), m.getTransitionOutput(t));
                }
                x.setTransition(split, j, (int) m.getSuccessor(in.successor, j), o);
                x.setTransition(in.state, in.input, split, in.output);
                return new Mutant("split", Map.of("state", in.successor, "via_state", in.state, "via_input", in.input,
                        "input", j, "output", o), x);
            });
        })).iterator();
    }

    private record Transition(int state, String input, int successor, String output) {}

    private static List<Transition> transitions(CompactMealy<String, String> m, List<String> inputs) {
        List<Transition> out = new ArrayList<>();
        for (int s = 0; s < m.size(); s++) {
            for (String i : inputs) {
                var t = m.getTransition(s, i);
                if (t != null) out.add(new Transition(s, i, m.getSuccessor(t), m.getTransitionOutput(t)));
            }
        }
        return out;
    }

    private static CompactMealy<String, String> copy(CompactMealy<String, String> m, List<String> inputs, int extra) {
        var x = new CompactMealy<String, String>(Alphabets.fromList(inputs));
        for (int s = 0; s < m.size() + extra; s++) {
            if (s == m.getInitialState()) x.addInitialState();
            else x.addState();
        }
        for (Transition t : transitions(m, inputs)) x.setTransition(t.state, t.input, t.successor, t.output);
        return x;
    }
}
