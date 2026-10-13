package autosdls.core.report;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.function.Function;

import autosdls.adapter.Symbols;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.serialization.dot.DOTParsers;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;

/** Reading models back (AALpy or LearnLib DOT) and comparing them. */
public final class ModelIO {

    private ModelIO() {}

    /** Parses a Mealy DOT file with {@code in/out} edge labels both AALpy's and GraphDOT's form. */
    public static CompactMealy<String, String> readMealy(Path dot) throws IOException {
        try (InputStream is = Files.newInputStream(dot)) {
            return DOTParsers.mealy().readModel(is).model;
        } catch (net.automatalib.exception.FormatException e) {
            throw new IOException("not a Mealy DOT file: " + dot, e);
        }
    }

    /**
     * Re-labels a model's inputs, e.g. {@code REKEY_SA} (AALpy prototype) to
     * {@code REKEY_SA(SPI_1, KEY_A)} (current alphabet), so models over different symbol
     * spellings can be compared.
     */
    public static CompactMealy<String, String> relabelInputs(MealyMachine<?, String, ?, String> m,
                                                             Collection<String> oldInputs,
                                                             Function<String, String> rename) {
        Alphabet<String> newAlphabet = Alphabets.fromList(oldInputs.stream().map(rename).toList());
        CompactMealy<String, String> out = new CompactMealy<>(newAlphabet);
        return copy(m, oldInputs, rename, out);
    }

    private static <S, T> CompactMealy<String, String> copy(MealyMachine<S, String, T, String> m,
                                                            Collection<String> inputs,
                                                            Function<String, String> rename,
                                                            CompactMealy<String, String> out) {
        java.util.Map<S, Integer> map = new java.util.HashMap<>();
        for (S s : m.getStates()) {
            map.put(s, s.equals(m.getInitialState()) ? out.addInitialState() : out.addState());
        }
        for (S s : m.getStates()) {
            for (String i : inputs) {
                T t = m.getTransition(s, i);
                if (t != null) {
                    out.addTransition(map.get(s), rename.apply(i), map.get(m.getSuccessor(t)), m.getTransitionOutput(t));
                }
            }
        }
        return out;
    }

    /** Maps a parametrised symbol to the bare name the AALpy prototype used. */
    public static Function<String, String> byBaseName(Collection<String> targetInputs) {
        return old -> targetInputs.stream().filter(t -> Symbols.baseName(t).equals(old)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("no current symbol with base name " + old));
    }

    /** {@code null} if equivalent, else a separating input word. */
    public static Word<String> separatingWord(MealyMachine<?, String, ?, String> a,
                                              MealyMachine<?, String, ?, String> b,
                                              Collection<String> inputs) {
        return Automata.findSeparatingWord(a, b, inputs);
    }
}
