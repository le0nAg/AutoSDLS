package autosdls.core.explore;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;

import net.automatalib.word.Word;

/**
 * Word helpers. Enumeration is lazy: {@code k^len} words over a realistic alphabet are far more
 * than any budget spends, so nothing here materializes a whole layer.
 */
final class Words {

    private Words() {}

    @SafeVarargs
    static Word<String> concat(List<String>... parts) {
        List<String> all = new ArrayList<>();
        for (List<String> p : parts) all.addAll(p);
        return Word.fromList(all);
    }

    static List<String> repeat(List<String> w, int times) {
        List<String> out = new ArrayList<>(w.size() * times);
        for (int k = 0; k < times; k++) out.addAll(w);
        return out;
    }

    /** {@code k^len}, saturating at {@link Long#MAX_VALUE}. */
    static long count(int k, int len) {
        long n = 1;
        for (int i = 0; i < len; i++) {
            if (k != 0 && n > Long.MAX_VALUE / k) return Long.MAX_VALUE;
            n *= k;
        }
        return n;
    }

    /** The {@code idx}-th word of length {@code len} in shortlex order (mixed radix, first symbol most significant). */
    static List<String> at(List<String> inputs, int len, long idx) {
        String[] w = new String[len];
        int k = inputs.size();
        for (int p = len - 1; p >= 0; p--) {
            w[p] = inputs.get((int) (idx % k));
            idx /= k;
        }
        return List.of(w);
    }

    /** Every word over {@code inputs} of exactly {@code len} symbols, shortlex order, one at a time. */
    static Iterator<List<String>> all(List<String> inputs, int len) {
        int k = inputs.size();
        return new Iterator<>() {
            private final int[] digits = new int[len];
            private boolean done = k == 0 && len > 0;

            @Override
            public boolean hasNext() {
                return !done;
            }

            @Override
            public List<String> next() {
                if (done) throw new NoSuchElementException();
                String[] w = new String[len];
                for (int p = 0; p < len; p++) w[p] = inputs.get(digits[p]);
                int p = len - 1;
                while (p >= 0 && ++digits[p] == k) digits[p--] = 0;
                if (p < 0) done = true;
                return List.of(w);
            }
        };
    }

    /** Every word with length in {@code [min, max]}, shortlex order, lazily. */
    static Iterator<List<String>> all(List<String> inputs, int min, int max) {
        return LazyIterators.flatMap(LazyIterators.range(Math.max(0, min), max + 1), len -> all(inputs, len));
    }
}
