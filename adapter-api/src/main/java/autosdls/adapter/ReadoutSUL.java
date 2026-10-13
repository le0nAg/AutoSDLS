package autosdls.adapter;

import java.util.Map;

import de.learnlib.sul.SUL;

/**
 * A SUL whose state can be observed without perturbing it: the black-box flavour of Meijer &
 * van de Pol's {@code ObservableSUL} (Sound black-box checking in the LearnLib, 2019). Their
 * {@code getState()} returns the implementation's internal state; here the observation is the
 * adapter's {@code OBSERVE} readout (PROTOCOL.md §2), a projection of that state the adapter
 * declares. Two positions in a run with equal readouts are taken to be the same implementation
 * state — the state-equivalence assumption every sound-BBC verdict is relative to, and one the
 * core checks for consistency with the learned model but cannot prove.
 */
public interface ReadoutSUL extends SUL<String, String> {

    /** The readout after the steps of the current query: field → value; empty if unsupported or the query is dead. */
    Map<String, String> readout();
}
