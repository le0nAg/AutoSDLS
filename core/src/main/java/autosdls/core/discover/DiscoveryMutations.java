package autosdls.core.discover;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Random;
import java.util.stream.IntStream;
import java.util.stream.Stream;

final class DiscoveryMutations {
    private DiscoveryMutations() {}

    /**
     * Every parent is mutated; {@code parent_selection: novelty} only puts parents whose execution
     * showed new behavior first in each round (ties keep the seeded shuffle). Parents whose
     * histories look redundant stay: they may still accumulate hidden state.
     *
     * @param novelty parent id -> novelty score of its execution (absent = 0)
     * @param context the target context every generated word is proposed under
     */
    static Iterator<DiscoveryCorpus.Entry> generate(List<DiscoveryCorpus.Entry> parents, Map<String, Integer> novelty,
                                                    List<String> alphabet, DiscoveryConfig config, long seed,
                                                    Map<String, Object> context) {
        List<Iterator<DiscoveryCorpus.Entry>> lanes = new ArrayList<>();
        List<DiscoveryCorpus.Entry> ordered = new ArrayList<>(parents);
        Collections.shuffle(ordered, new Random(seed));
        if (config.parentSelection.equals("novelty")) {
            ordered.sort(Comparator.comparingInt(e -> -novelty.getOrDefault(e.id(), 0)));
        }
        for (var parent : ordered) {
            for (String operator : config.operators) {
                lanes.add(mutations(parent, ordered, alphabet, config, operator, context).iterator());
            }
        }
        return roundRobin(lanes);
    }

    static <T> Iterator<T> roundRobin(List<Iterator<T>> lanes) {
        var queue = new ArrayDeque<>(lanes);
        return new Iterator<>() {
            public boolean hasNext() {
                while (!queue.isEmpty() && !queue.peek().hasNext()) queue.remove();
                return !queue.isEmpty();
            }
            public T next() {
                if (!hasNext()) throw new NoSuchElementException();
                var lane = queue.remove();
                T result = lane.next();
                queue.add(lane);
                return result;
            }
        };
    }

    private static Stream<DiscoveryCorpus.Entry> mutations(DiscoveryCorpus.Entry parent,
            List<DiscoveryCorpus.Entry> peers, List<String> alphabet, DiscoveryConfig c, String op, Map<String, Object> context) {
        List<String> word = parent.inputs();
        int n = word.size();
        return switch (op) {
            case "insert" -> n >= c.maxLength ? Stream.empty() : IntStream.rangeClosed(0, n).boxed()
                    .flatMap(at -> alphabet.stream().map(symbol -> edit(parent, op, at, at,
                            List.of(symbol), Map.of("at", at, "symbol", symbol), context)));
            case "delete" -> IntStream.range(0, n).mapToObj(at -> edit(parent, op, at, at + 1,
                    List.of(), Map.of("at", at), context));
            case "substitute" -> IntStream.range(0, n).boxed().flatMap(at -> alphabet.stream()
                    .filter(symbol -> !symbol.equals(word.get(at)))
                    .map(symbol -> edit(parent, op, at, at + 1, List.of(symbol), Map.of("at", at, "symbol", symbol), context)));
            case "swap" -> IntStream.range(0, Math.max(0, n - 1)).filter(at -> !word.get(at).equals(word.get(at + 1)))
                    .mapToObj(at -> edit(parent, op, at, at + 2, List.of(word.get(at + 1), word.get(at)), Map.of("at", at), context));
            case "repeat" -> IntStream.range(0, n).boxed().flatMap(from -> IntStream.rangeClosed(from + 1, n).boxed()
                    .flatMap(to -> c.repetitions.stream().filter(k -> n + (long) (to - from) * (k - 1) <= c.maxLength)
                            .map(k -> {
                                List<String> repeated = new ArrayList<>();
                                for (int j = 0; j < k; j++) repeated.addAll(word.subList(from, to));
                                return edit(parent, op, from, to, repeated, Map.of("from", from, "to", to, "count", k), context);
                            })));
            case "splice" -> peers.stream().filter(p -> !p.id().equals(parent.id())).flatMap(peer ->
                    IntStream.rangeClosed(0, n).boxed().flatMap(cut -> IntStream.rangeClosed(0, peer.inputs().size())
                            .filter(start -> (long) cut + peer.inputs().size() - start <= c.maxLength).mapToObj(start -> {
                                List<String> joined = new ArrayList<>(word.subList(0, cut));
                                joined.addAll(peer.inputs().subList(start, peer.inputs().size()));
                                return DiscoveryCorpus.entry(joined, parent.source(), List.of(parent.id(), peer.id()), op,
                                        Map.of("cut", cut, "start", start), context);
                            })));
            default -> throw new IllegalArgumentException("unknown mutation " + op);
        };
    }

    private static DiscoveryCorpus.Entry edit(DiscoveryCorpus.Entry parent, String op, int from, int to,
                                               List<String> replacement, Map<String, Object> args, Map<String, Object> context) {
        List<String> result = new ArrayList<>(parent.inputs().subList(0, from));
        result.addAll(replacement);
        result.addAll(parent.inputs().subList(to, parent.inputs().size()));
        return DiscoveryCorpus.entry(result, parent.source(), List.of(parent.id()), op, args, context);
    }
}
