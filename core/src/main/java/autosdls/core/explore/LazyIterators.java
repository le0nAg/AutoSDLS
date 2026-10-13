package autosdls.core.explore;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.function.Function;
import java.util.stream.IntStream;

/** Nested loops as lazy iterators: candidate suites are far larger than any budget spends. */
final class LazyIterators {

    private LazyIterators() {}

    static Iterator<Integer> range(int n) {
        return IntStream.range(0, n).iterator();
    }

    static Iterator<Integer> range(int from, int to) {
        return IntStream.range(from, to).iterator();
    }

    static <A, B> Iterator<B> flatMap(Iterator<A> outer, Function<A, Iterator<B>> inner) {
        return new Iterator<>() {
            private Iterator<B> current = Collections.emptyIterator();

            @Override
            public boolean hasNext() {
                while (!current.hasNext()) {
                    if (!outer.hasNext()) return false;
                    current = inner.apply(outer.next());
                }
                return true;
            }

            @Override
            public B next() {
                if (!hasNext()) throw new NoSuchElementException();
                return current.next();
            }
        };
    }

    static <A, B> Iterator<B> map(Iterator<A> it, Function<A, B> f) {
        return new Iterator<>() {
            @Override
            public boolean hasNext() {
                return it.hasNext();
            }

            @Override
            public B next() {
                return f.apply(it.next());
            }
        };
    }

    /** One element from each source in turn, skipping exhausted sources: a fair share for every source. */
    static <T> Iterator<T> roundRobin(List<Iterator<T>> sources) {
        Deque<Iterator<T>> queue = new ArrayDeque<>(sources);
        return new Iterator<>() {
            @Override
            public boolean hasNext() {
                while (!queue.isEmpty() && !queue.peekFirst().hasNext()) queue.pollFirst();
                return !queue.isEmpty();
            }

            @Override
            public T next() {
                if (!hasNext()) throw new NoSuchElementException();
                Iterator<T> it = queue.pollFirst();
                T t = it.next();
                queue.addLast(it);
                return t;
            }
        };
    }
}
