package autosdls.core.explore;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.SplittableRandom;
import java.util.TreeSet;
import java.util.function.LongFunction;

import autosdls.core.config.RunConfig;
import autosdls.core.ltsmin.StateLabels;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;

/**
 * Everything the generators need about one hypothesis, computed once per equivalence query.
 * The hypothesis is copied into a {@link CompactMealy} whose states are numbered in BFS order
 * from the initial state, so state {@code 0} is initial and no learner state object outlives the
 * refinement that replaces it.
 *
 * <p>Candidate generation is metered separately from SUT symbols ({@code budget.max_generation_steps}):
 * a generator that runs out stops early and its lane reports {@code GENERATION_CUTOFF}, never an
 * exhausted suite. Sampling draws from {@link #random(String)}, one reproducible stream per use.
 */
public final class HypothesisContext {

    /** Generation work done while building the context itself (continuations, histories). */
    static final String CONTEXT = "context";

    private final int id;
    private final long seed;
    private final CompactMealy<String, String> hypothesis;
    private final List<String> inputs;
    private final Map<String, Integer> index = new HashMap<>();
    private final RunConfig.Exploration settings;
    private final TraceTree traces;
    private final List<List<String>> access;
    private final Map<String, Long> truncated = new LinkedHashMap<>();
    private final TreeSet<String> truncatedLowerBound = new TreeSet<>();
    private final Map<String, Object> notes = new LinkedHashMap<>();
    private final BitSet covered = new BitSet();
    private final BitSet coveredPairs = new BitSet();
    private final TreeSet<String> cutoff = new TreeSet<>();
    private final Map<Integer, int[]> distTo = new HashMap<>();
    private List<List<Integer>> predecessors;
    private long generationSteps;
    private final List<List<List<String>>> histories;
    private final List<List<String>> continuations;

    private HypothesisContext(int id, long seed, CompactMealy<String, String> hypothesis, List<String> inputs,
                              RunConfig.Exploration settings, List<Word<String>> usefulCounterexamples,
                              List<List<String>> usefulSuffixes, TraceTree traces) {
        this.id = id;
        this.seed = seed;
        this.hypothesis = hypothesis;
        this.inputs = inputs;
        for (int i = 0; i < inputs.size(); i++) index.put(inputs.get(i), i);
        this.settings = settings;
        this.traces = traces;
        Map<Integer, List<String>> acc = StateLabels.accessSequences(hypothesis, inputs);
        this.access = new ArrayList<>();
        for (int s = 0; s < hypothesis.size(); s++) {
            access.add(acc.get(s));
        }
        this.histories = histories(usefulCounterexamples);
        this.continuations = continuations(usefulSuffixes);
    }

    /**
     * @param usefulCounterexamples input words of counterexamples confirmed on earlier hypotheses;
     *                              their prefixes become alternative histories
     * @param usefulSuffixes        continuations that exposed earlier counterexamples
     */
    public static <S, T> HypothesisContext of(int id, MealyMachine<S, String, T, String> hypothesis, List<String> inputs,
                                              RunConfig.Exploration settings, List<Word<String>> usefulCounterexamples,
                                              List<List<String>> usefulSuffixes) {
        return of(id, 0, hypothesis, inputs, settings, usefulCounterexamples, usefulSuffixes, null);
    }

    /**
     * @param seed   the run seed; every sampling stream is derived from it, the stream name and {@code id}
     * @param traces this run's executed histories (for {@code trace_frontier}), or {@code null}
     */
    public static <S, T> HypothesisContext of(int id, long seed, MealyMachine<S, String, T, String> hypothesis,
                                              List<String> inputs, RunConfig.Exploration settings,
                                              List<Word<String>> usefulCounterexamples, List<List<String>> usefulSuffixes,
                                              TraceTree traces) {
        List<String> ins = List.copyOf(inputs);
        return new HypothesisContext(id, seed, snapshot(hypothesis, ins), ins, settings, usefulCounterexamples,
                usefulSuffixes, traces);
    }

    /** Reachable part of {@code m}, states numbered in BFS order (inputs in alphabet order). */
    static <S, T> CompactMealy<String, String> snapshot(MealyMachine<S, String, T, String> m, List<String> inputs) {
        Alphabet<String> alphabet = Alphabets.fromList(inputs);
        CompactMealy<String, String> copy = new CompactMealy<>(alphabet);
        Map<S, Integer> index = new HashMap<>();
        Deque<S> queue = new ArrayDeque<>();
        S init = m.getInitialState();
        index.put(init, copy.addInitialState());
        queue.add(init);
        List<S> order = new ArrayList<>();
        while (!queue.isEmpty()) {
            S s = queue.poll();
            order.add(s);
            for (String i : inputs) {
                S t = m.getSuccessor(s, i);
                if (t != null && !index.containsKey(t)) {
                    index.put(t, copy.addState());
                    queue.add(t);
                }
            }
        }
        for (S s : order) {
            for (String i : inputs) {
                T t = m.getTransition(s, i);
                if (t != null) {
                    copy.addTransition(index.get(s), i, index.get(m.getSuccessor(t)), m.getTransitionOutput(t));
                }
            }
        }
        return copy;
    }

    /**
     * Per state: the shortest access first, then prefixes of earlier counterexamples that the
     * hypothesis maps to the state, then transition-cover words {@code access(p)·a}; deduplicated,
     * capped at {@code access.max_histories_per_state}.
     */
    private List<List<List<String>>> histories(List<Word<String>> usefulCounterexamples) {
        List<LinkedHashSet<List<String>>> candidates = new ArrayList<>();
        for (int s = 0; s < hypothesis.size(); s++) {
            LinkedHashSet<List<String>> c = new LinkedHashSet<>();
            c.add(access.get(s));
            candidates.add(c);
        }
        for (Word<String> w : usefulCounterexamples) {
            Integer cur = hypothesis.getInitialState();
            List<String> prefix = new ArrayList<>();
            for (String i : w) {
                if (!index.containsKey(i)) break;
                cur = hypothesis.getSuccessor(cur, i);
                if (cur == null) break;
                prefix.add(i);
                candidates.get(cur).add(List.copyOf(prefix));
            }
        }
        List<List<List<String>>> cover = new ArrayList<>();
        for (int s = 0; s < hypothesis.size(); s++) cover.add(new ArrayList<>());
        for (int p = 0; p < hypothesis.size(); p++) {
            for (String a : inputs) {
                Integer q = hypothesis.getSuccessor(p, a);
                if (q == null) continue;
                List<String> w = new ArrayList<>(access.get(p));
                w.add(a);
                cover.get(q).add(List.copyOf(w));
            }
        }
        Comparator<List<String>> shortlex = shortlex();
        List<List<List<String>>> out = new ArrayList<>();
        for (int s = 0; s < hypothesis.size(); s++) {
            cover.get(s).sort(shortlex);
            candidates.get(s).addAll(cover.get(s));
            List<List<String>> all = new ArrayList<>(candidates.get(s));
            int cap = settings.maxHistoriesPerState;
            if (all.size() > cap) truncate("histories", all.size() - cap);
            out.add(List.copyOf(all.subList(0, Math.min(cap, all.size()))));
        }
        return out;
    }

    /** One source of continuation candidates, addressed by index so a capped share can be sampled without materializing it. */
    private record Category(String name, long size, LongFunction<List<String>> get) {

        static Category of(String name, List<List<String>> words) {
            return new Category(name, words.size(), i -> words.get((int) i));
        }
    }

    /**
     * The shared continuation set: the empty word (the experiment's own outputs), then single
     * inputs, the hypothesis characterizing set, earlier useful suffixes and generic words of length
     * {@code 2..max_generic_depth}; deduplicated, capped at {@code continuations.max_per_state}.
     * Generic words stay in because a characterizing set only separates known states — a one-state
     * hypothesis has none worth the name.
     *
     * <p>Balanced ({@code continuations.balanced}, the default): slots are filled one category at
     * a time in turn, so single inputs cannot use up the cap on a large alphabet; a category that
     * cannot fit whole is sampled from a reproducible rotated offset with a stride coprime to its
     * size, so successive hypotheses see different subsets. The result is ordered by length.
     * Unbalanced: categories fill the cap in the order above (the item-1 behaviour).
     */
    private List<List<String>> continuations(List<List<String>> usefulSuffixes) {
        List<Category> cats = new ArrayList<>();
        if (settings.maxGenericDepth >= 1) cats.add(Category.of("single", inputs.stream().map(List::of).toList()));
        if (settings.characterizingSet && hypothesis.size() > 1) {
            List<Word<String>> w = new ArrayList<>(Automata.characterizingSet(hypothesis, inputs));
            w.sort(Comparator.comparing(Word::asList, shortlex()));
            cats.add(Category.of("characterizing", w.stream().map(Word::asList).toList()));
        }
        cats.add(Category.of("useful", usefulSuffixes.stream().map(List::copyOf).toList()));
        if (settings.maxGenericDepth >= 2) cats.add(generic(settings.maxGenericDepth));

        int cap = settings.continuationsPerState;
        LinkedHashSet<List<String>> out = new LinkedHashSet<>();
        out.add(List.of());
        long[] consumed = new long[cats.size()];
        long[] selected = new long[cats.size()];
        if (!settings.continuationsBalanced) {
            for (int c = 0; c < cats.size(); c++) {
                Category cat = cats.get(c);
                while (out.size() < cap && consumed[c] < cat.size()) {
                    spend(CONTEXT, 1);
                    if (out.add(cat.get().apply(consumed[c]++))) selected[c]++;
                }
            }
        } else {
            SplittableRandom r = random("continuations");
            long share = Math.max(1, (cap - 1) / Math.max(1, cats.size()));
            long[] offset = new long[cats.size()];
            long[] stride = new long[cats.size()];
            for (int c = 0; c < cats.size(); c++) {
                long n = cats.get(c).size();
                stride[c] = 1;
                if (n > share) {
                    offset[c] = r.nextLong(n);
                    stride[c] = coprimeStride(n, r);
                }
            }
            boolean progressed = true;
            while (out.size() < cap && progressed) {
                progressed = false;
                for (int c = 0; c < cats.size() && out.size() < cap; c++) {
                    Category cat = cats.get(c);
                    while (consumed[c] < cat.size()) {
                        spend(CONTEXT, 1);
                        long i = Math.floorMod(offset[c] + mulMod(consumed[c]++, stride[c], cat.size()), cat.size());
                        if (out.add(cat.get().apply(i))) {
                            selected[c]++;
                            progressed = true;
                            break;
                        }
                    }
                }
            }
        }
        Map<String, Object> categories = new LinkedHashMap<>();
        for (int c = 0; c < cats.size(); c++) {
            Category cat = cats.get(c);
            categories.put(cat.name(), Map.of("available", cat.size(), "selected", selected[c]));
            if (consumed[c] < cat.size()) truncate("continuations." + cat.name(), cat.size() - consumed[c]);
        }
        notes.put("continuations", categories);
        List<List<String>> all = new ArrayList<>(out);
        if (settings.continuationsBalanced) all.sort(Comparator.comparingInt(List::size));
        return List.copyOf(all);
    }

    /** Generic words of length {@code 2..depth}, addressed by shortlex index across the layers. */
    private Category generic(int depth) {
        int k = inputs.size();
        long[] layer = new long[depth + 1];
        long total = 0;
        for (int len = 2; len <= depth; len++) {
            layer[len] = Words.count(k, len);
            total = total > Long.MAX_VALUE - layer[len] ? Long.MAX_VALUE : total + layer[len];
        }
        return new Category("generic", total, i -> {
            long rest = i;
            for (int len = 2; len <= depth; len++) {
                if (rest < layer[len]) return Words.at(inputs, len, rest);
                rest -= layer[len];
            }
            throw new IndexOutOfBoundsException(i);
        });
    }

    /** A stride in {@code [1, n)} coprime to {@code n}: {@code offset + j·stride (mod n)} then visits every index once. */
    static long coprimeStride(long n, SplittableRandom r) {
        if (n <= 2) return 1;
        long s = 1 + r.nextLong(n - 1);
        while (gcd(s, n) != 1) s = s % (n - 1) + 1;
        return s;
    }

    private static long gcd(long a, long b) {
        while (b != 0) {
            long t = a % b;
            a = b;
            b = t;
        }
        return a;
    }

    private static long mulMod(long a, long b, long m) {
        try {
            return Math.multiplyExact(a, b) % m;
        } catch (ArithmeticException e) {
            return BigInteger.valueOf(a).multiply(BigInteger.valueOf(b)).mod(BigInteger.valueOf(m)).longValue();
        }
    }

    Comparator<List<String>> shortlex() {
        return Comparator.<List<String>>comparingInt(List::size).thenComparing((a, b) -> {
            for (int k = 0; k < a.size(); k++) {
                int c = Integer.compare(index.get(a.get(k)), index.get(b.get(k)));
                if (c != 0) return c;
            }
            return 0;
        });
    }

    void truncate(String what, long n) {
        truncated.merge(what, n, Long::sum);
    }

    /** {@code n} more candidates of kind {@code what} were dropped, and enumeration stopped before counting the rest. */
    void truncateAtLeast(String what, long n) {
        truncate(what, n);
        truncatedLowerBound.add(what);
    }

    /** Extra per-round facts for the report (effective checkpoints, continuation categories, …). */
    void note(String key, Object value) {
        notes.put(key, value);
    }

    /**
     * A reproducible random stream for one use ({@code "continuations"}, {@code "cycles"}, …),
     * derived from the run seed, the stream name and the hypothesis id: adding a new stream never
     * perturbs an existing one.
     */
    public SplittableRandom random(String stream) {
        long h = seed;
        h = h * 0x9E3779B97F4A7C15L + stream.hashCode();
        h = h * 0x9E3779B97F4A7C15L + id;
        return new SplittableRandom(h);
    }

    /**
     * Charges {@code n} generation steps to {@code who}; false (and {@code who} is marked cut off)
     * once the hypothesis's generation budget is spent.
     */
    boolean spend(String who, long n) {
        generationSteps += n;
        if (generationSteps > settings.maxGenerationSteps) {
            cutoff.add(who);
            return false;
        }
        return true;
    }

    boolean generationExhausted() {
        return generationSteps >= settings.maxGenerationSteps;
    }

    /** Whether {@code strategy}'s candidates were cut short by the generation budget. */
    public boolean generationCutoff(String strategy) {
        return cutoff.contains(strategy) || cutoff.contains(CONTEXT);
    }

    /** {@code it}, charging one generation step per element and stopping once the budget is spent. */
    <T> Iterator<T> metered(String who, Iterator<T> it) {
        return new Iterator<>() {
            @Override
            public boolean hasNext() {
                if (generationExhausted()) {
                    cutoff.add(who);
                    return false;
                }
                return it.hasNext();
            }

            @Override
            public T next() {
                if (!hasNext()) throw new NoSuchElementException();
                spend(who, 1);
                return it.next();
            }
        };
    }

    /** Marks the transitions (and adjacent transition pairs) a probe followed with matching outputs. */
    void cover(List<String> word, int matchedSteps) {
        int k = inputs.size();
        Integer cur = hypothesis.getInitialState();
        int prevState = -1;
        int prevInput = -1;
        for (int j = 0; j < matchedSteps && cur != null; j++) {
            Integer in = index.get(word.get(j));
            if (in == null) return;
            covered.set(cur * k + in);
            if (prevState >= 0) coveredPairs.set(pairIndex(prevState, prevInput, in));
            prevState = cur;
            prevInput = in;
            cur = hypothesis.getSuccessor(cur, word.get(j));
        }
    }

    private int pairIndex(int q, int a, int b) {
        int k = inputs.size();
        return (q * k + a) * k + b;
    }

    /** Whether inputs {@code a} then {@code b} have been followed from state {@code q} with matching outputs. */
    public boolean pairCovered(int q, int a, int b) {
        return coveredPairs.get(pairIndex(q, a, b));
    }

    /**
     * Shortest distance (in transitions) from every state to {@code s}, {@link Integer#MAX_VALUE}
     * when {@code s} is unreachable: a walk with fewer symbols left than its distance cannot
     * close a cycle at {@code s}.
     */
    int[] distanceTo(int s) {
        return distTo.computeIfAbsent(s, t -> {
            if (predecessors == null) {
                predecessors = new ArrayList<>();
                for (int q = 0; q < hypothesis.size(); q++) predecessors.add(new ArrayList<>());
                for (int q = 0; q < hypothesis.size(); q++) {
                    for (String i : inputs) {
                        Integer n = hypothesis.getSuccessor(q, i);
                        if (n != null) predecessors.get(n).add(q);
                    }
                }
                spend(CONTEXT, (long) hypothesis.size() * inputs.size());
            }
            int[] d = new int[hypothesis.size()];
            Arrays.fill(d, Integer.MAX_VALUE);
            d[t] = 0;
            Deque<Integer> queue = new ArrayDeque<>(List.of(t));
            while (!queue.isEmpty()) {
                int q = queue.poll();
                for (int p : predecessors.get(q)) {
                    if (d[p] == Integer.MAX_VALUE) {
                        d[p] = d[q] + 1;
                        queue.add(p);
                    }
                }
            }
            return d;
        });
    }

    public int id() { return id; }

    public CompactMealy<String, String> hypothesis() { return hypothesis; }

    public List<String> inputs() { return inputs; }

    /** Position of {@code input} in {@link #inputs()}, or {@code null}. */
    public Integer indexOf(String input) { return index.get(input); }

    public RunConfig.Exploration settings() { return settings; }

    public int states() { return hypothesis.size(); }

    /** This run's executed histories, or {@code null} when none are kept. */
    public TraceTree traces() { return traces; }

    /** Shortest access word of state {@code s}. */
    public List<String> access(int s) { return access.get(s); }

    /** Up to {@code max_histories_per_state} histories into {@code s}, the shortest access first. */
    public List<List<String>> histories(int s) { return histories.get(s); }

    public List<List<String>> continuations() { return continuations; }

    /** Candidates dropped by the context's caps, by kind. */
    public Map<String, Long> truncated() { return truncated; }

    /** Kinds in {@link #truncated()} whose count is only a lower bound (enumeration stopped early). */
    public List<String> truncatedLowerBound() { return List.copyOf(truncatedLowerBound); }

    public Map<String, Object> notes() { return notes; }

    public long generationSteps() { return generationSteps; }

    /** Strategies (or {@code context}) cut short by the generation budget. */
    public List<String> generationCutoffs() { return List.copyOf(cutoff); }

    public int coveredTransitions() { return covered.cardinality(); }

    public int totalTransitions() { return hypothesis.size() * inputs.size(); }

    public int coveredPairs() { return coveredPairs.cardinality(); }

    public long totalPairs() { return (long) hypothesis.size() * inputs.size() * inputs.size(); }

    /** Hypothesis state reached by {@code word} from the initial state, or {@code null}. */
    public Integer stateAfter(List<String> word) {
        Integer cur = hypothesis.getInitialState();
        for (String i : word) {
            if (cur == null) return null;
            cur = hypothesis.getSuccessor(cur, i);
        }
        return cur;
    }
}
