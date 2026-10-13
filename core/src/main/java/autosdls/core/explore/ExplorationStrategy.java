package autosdls.core.explore;

import java.util.Iterator;

/**
 * Turns a hypothesis into candidate probes; never touches the SUT. The iterator is lazy and
 * finite: running out means the strategy's declared bounded selection is done. Candidates a
 * strategy drops because of its own caps are counted with {@link HypothesisContext#truncate}.
 */
public interface ExplorationStrategy {

    String id();

    Iterator<Probe> probes(HypothesisContext context);
}
