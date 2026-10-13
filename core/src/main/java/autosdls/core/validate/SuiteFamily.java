package autosdls.core.validate;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.SplittableRandom;

import autosdls.core.config.RunConfig;
import autosdls.core.explore.ExplorationOracle;
import autosdls.core.explore.ExplorationStrategy;
import autosdls.core.explore.HypothesisContext;
import autosdls.core.explore.Probe;
import autosdls.core.explore.ProbeOrigin;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;

/**
 * One declared part of the validation suite: a finite, lazily generated sequence of probes.
 * {@code random} and {@code generic} do not look at the model, so its errors cannot shape the
 * whole suite; {@code structured} runs the item-1 generators on the frozen model; {@code regression}
 * replays supplied traces and is reported apart from the held-out families.
 *
 * @param context the frozen-model context of {@code structured} (its generation cutoffs), else {@code null}
 */
record SuiteFamily(String id, Iterator<Probe> probes, String purpose, HypothesisContext context, String declared) {

    /** Model id carried in probe origins and records: the frozen model is never a learner hypothesis. */
    static final int MODEL = 0;

    boolean generationCutoff() {
        if (context == null) return false;
        return !context.generationCutoffs().isEmpty();
    }

    /** {@code words} random words of length {@code [min,max]}, from a stream of their own. */
    static SuiteFamily random(List<String> inputs, int words, int min, int max, long seed) {
        SplittableRandom r = new SplittableRandom(seed ^ 0x52414E444F4DL);
        Iterator<Probe> it = new Iterator<>() {
            int left = words;

            @Override
            public boolean hasNext() {
                return left > 0;
            }

            @Override
            public Probe next() {
                if (left-- <= 0) throw new NoSuchElementException();
                int len = min + r.nextInt(max - min + 1);
                List<String> w = new ArrayList<>(len);
                for (int k = 0; k < len; k++) w.add(inputs.get(r.nextInt(inputs.size())));
                return new Probe(Word.fromList(w), new ProbeOrigin("random", MODEL, List.of(), w, null, List.of()));
            }
        };
        return new SuiteFamily("random", it, "validation", null, words + " words, length " + min + ".." + max);
    }

    /** Every word of length {@code 1..depth} from the initial state, shortest first. */
    static SuiteFamily generic(List<String> inputs, int depth) {
        Iterator<Probe> it = new Iterator<>() {
            int len = 1;
            int[] digits = new int[1];
            boolean done = inputs.isEmpty();

            @Override
            public boolean hasNext() {
                return !done;
            }

            @Override
            public Probe next() {
                if (done) throw new NoSuchElementException();
                List<String> w = new ArrayList<>(len);
                for (int d : digits) w.add(inputs.get(d));
                advance();
                return new Probe(Word.fromList(w), new ProbeOrigin("generic", MODEL, List.of(), w, null, List.of()));
            }

            private void advance() {
                for (int k = len - 1; k >= 0; k--) {
                    if (++digits[k] < inputs.size()) return;
                    digits[k] = 0;
                }
                if (++len > depth) done = true;
                else digits = new int[len];
            }
        };
        long n = 0;
        for (int l = 1, p = 1; l <= depth; l++) n += (p = (int) Math.min(Integer.MAX_VALUE, (long) p * inputs.size()));
        return new SuiteFamily("generic", it, "validation", null, "all " + n + " words of length 1.." + depth);
    }

    /** The item-1 strategies on the frozen model, probes taken from them round-robin. */
    static SuiteFamily structured(CompactMealy<String, String> model, List<String> inputs, RunConfig.Exploration settings, long seed) {
        HypothesisContext ctx = HypothesisContext.of(MODEL, seed, model, inputs, settings, List.of(), List.of(), null);
        List<ExplorationStrategy> strategies = ExplorationOracle.strategies(settings.strategies);
        List<Iterator<Probe>> its = new ArrayList<>();
        for (ExplorationStrategy s : strategies) its.add(s.probes(ctx));
        Iterator<Probe> rr = new Iterator<>() {
            int at;
            Probe next;

            @Override
            public boolean hasNext() {
                for (int tried = 0; next == null && tried < its.size(); tried++) {
                    Iterator<Probe> i = its.get(at);
                    at = (at + 1) % its.size();
                    if (i.hasNext()) next = i.next();
                }
                return next != null;
            }

            @Override
            public Probe next() {
                if (!hasNext()) throw new NoSuchElementException();
                Probe p = next;
                next = null;
                return p;
            }
        };
        return new SuiteFamily("structured", rr, "validation", ctx, "strategies " + settings.strategies + " on the frozen model");
    }

    /** Supplied words (previous counterexamples or failure traces): regression evidence, never held-out. */
    static SuiteFamily regression(List<List<String>> words) {
        Iterator<Probe> it = words.stream().map(w -> new Probe(Word.fromList(w),
                new ProbeOrigin("regression", MODEL, List.of(), w, null, List.of()))).iterator();
        return new SuiteFamily("regression", it, "regression", null, words.size() + " supplied words");
    }
}
