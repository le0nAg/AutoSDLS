package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.io.PrintStream;

import autosdls.core.Repo;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import autosdls.core.report.ModelIO;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.oracle.membership.SULOracle;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code schedule: per_query}: the runtime monitor on every query, a superset of {@code per_hypothesis}. */
class RuntimeMonitorTest {

    @TempDir
    Path tmp;

    @Test
    void aDifferentFreshReplayPreservesTheObservationWithoutClaimingReproduction() throws Exception {
        int[] resets = {0};
        SUL<String, String> alternating = new SUL<>() {
            @Override public void pre() { resets[0]++; }
            @Override public void post() {}
            @Override public String step(String in) { return resets[0] % 2 == 1 ? "OK" : "SA_INVALID_STATE"; }
        };
        RuntimeMonitor monitor = new RuntimeMonitor(alternating, PropertyCatalogueTest.catalogue(),
                List.of("START_SA(SPI_1)"), List.of("OK", "SA_INVALID_STATE"),
                Map.of("sa_lifecycle", "Unkeyed"), new PrintStream(PrintStream.nullOutputStream()));
        monitor.pre();
        monitor.step("START_SA(SPI_1)");
        monitor.post();
        monitor.confirmPending(new SULOracle<>(monitor), 1);
        assertEquals(2, resets[0], "confirmation must reset and execute the target");
        var detection = monitor.detections().get("SA-G1.r");
        assertTrue(detection != null, "a failed reproduction must not erase an actual observation");
        assertEquals(false, detection.confirmed());
        assertEquals(Finding.Evidence.OBSERVED, detection.finding().evidence());
        assertEquals(Finding.Reproduction.DIFFERED, detection.finding().reproduction());
        assertEquals(List.of("SA_INVALID_STATE"), detection.finding().replayOutputs());
        assertEquals(1, monitor.findings().size());

        // the monitor keeps listening: the next query that shows the violation is a new candidate,
        // and a fresh replay that matches this time makes it reproduced
        monitor.pre();                       // reset #3: answers OK
        monitor.step("START_SA(SPI_1)");
        monitor.post();
        assertEquals(Finding.Reproduction.NOT_ATTEMPTED, monitor.detections().get("SA-G1.r").finding().reproduction());
        resets[0]++;                         // skew parity so the replay (reset #5) answers OK again
        monitor.confirmPending(new SULOracle<>(monitor), 1);
        assertEquals(true, monitor.detections().get("SA-G1.r").confirmed());
        assertEquals(Finding.Evidence.REPRODUCED, monitor.detections().get("SA-G1.r").finding().evidence());
    }

    @Test
    void prerequisiteVerdictsInvalidatePendingAndPreviouslyConfirmedEffects() throws Exception {
        for (boolean confirmEffectFirst : List.of(false, true)) {
            SUL<String, String> alwaysOk = new SUL<>() {
                @Override public void pre() {}
                @Override public void post() {}
                @Override public String step(String in) { return "OK"; }
            };
            RuntimeMonitor monitor = new RuntimeMonitor(alwaysOk, PropertyCatalogueTest.catalogue(),
                    List.of("START_SA(SPI_1)", "STOP_SA(SPI_1)"), List.of("OK"),
                    Map.of("sa_lifecycle", "Unkeyed"), new PrintStream(PrintStream.nullOutputStream()));
            monitor.pre();
            monitor.step("START_SA(SPI_1)");
            monitor.step("STOP_SA(SPI_1)");
            monitor.post();
            assertTrue(monitor.detections().containsKey("SA-G1.e"));
            if (confirmEffectFirst) {
                monitor.confirmPending(new SULOracle<>(monitor), 1);
                assertTrue(monitor.detections().get("SA-G1.e").confirmed());
            }
            monitor.pre();
            monitor.step("STOP_SA(SPI_1)");
            monitor.post();
            monitor.confirmPending(new SULOracle<>(monitor), 1);
            assertTrue(monitor.detections().get("SA-G2.r").confirmed());
            assertNull(monitor.detections().get("SA-G1.e"));
            assertTrue(monitor.findings().stream().noneMatch(f -> f.monitor().equals("SA-G1.e")));
        }
    }

    LearnRun.Result learn(CompactMealy<String, String> sut, RunConfig.Schedule schedule, String name) throws Exception {
        return LearnRun.learn(new MealySimulatorSUL<>(sut), null, DfaPropertyOracleTest.a0(), DfaPropertyOracleTest.INIT,
                DfaPropertyOracleTest.cfg(schedule), tmp.resolve(name), name, Map.of());
    }

    @Test
    @SuppressWarnings("unchecked")
    void perQueryFindsTheSameMonitorsEarlierAndConfirmsThem() throws Exception {
        CompactMealy<String, String> sut = DfaPropertyOracleTest.gateA0();
        LearnRun.Result pq = learn(sut, RunConfig.Schedule.per_query, "pq");
        LearnRun.Result ph = learn(sut, RunConfig.Schedule.per_hypothesis, "ph");

        // which monitors are violated is unchanged; so is the learned model
        assertEquals(ph.report().verdicts(), pq.report().verdicts());
        assertEquals(DfaPropertyOracleTest.EXPECTED, pq.report().violated());
        assertNull(ModelIO.separatingWord(pq.model(), sut, pq.alphabet()));
        pq.findings().forEach(f -> assertTrue(f.confirmedOnSut(), f.toString()));

        Map<String, Object> bbc = (Map<String, Object>) pq.stats().get("bbc");
        Map<String, Object> runtime = (Map<String, Object>) bbc.get("runtime");
        Map<String, Object> tripped = (Map<String, Object>) runtime.get("tripped");
        // every violated monitor was seen at runtime, each confirmed by replay, each on a learner query
        assertEquals(DfaPropertyOracleTest.EXPECTED, tripped.keySet());
        for (Map.Entry<String, Object> e : tripped.entrySet()) {
            Map<String, Object> d = (Map<String, Object>) e.getValue();
            assertEquals(Boolean.TRUE, d.get("confirmed"), e.getKey());
            assertEquals("REPRODUCED", d.get("evidence"), e.getKey());
            assertEquals("MATCHED", d.get("reproduction"), e.getKey());
            assertTrue(((Number) d.get("query")).longValue() >= 1);
            assertTrue(((Number) d.get("step")).intValue() >= 1);
            List<String> ins = new java.util.ArrayList<>(), outs = new java.util.ArrayList<>();
            for (String pair : ((String) d.get("witness")).split(" · ")) {
                int slash = pair.lastIndexOf('/');
                ins.add(pair.substring(0, slash));
                outs.add(pair.substring(slash + 1));
            }
            assertEquals(outs, sut.computeOutput(ins).asList(), "the runtime witness is a real observation");
        }
        // the one-step guards are tripped within the learner's very first queries, before any hypothesis
        Map<String, Object> g5 = (Map<String, Object>) tripped.get("SA-G5.r");
        assertEquals(1, ((Number) g5.get("step")).intValue());
        assertTrue(((Number) runtime.get("steps_monitored")).longValue() > 0);
        assertTrue(((Number) runtime.get("queries")).longValue() > 0);
        // the per-hypothesis oracles still ran (per_query is a superset)
        assertTrue(((Number) bbc.get("monitors")).intValue() > 0);
        assertEquals("per_query", pq.stats().get("schedule"));
        assertTrue(Files.readString(tmp.resolve("pq/pq_report.md")).contains("Runtime monitor on every query"));
    }

    @Test
    void adapterInvariantsTripOnTheReadoutThatBreaksThem() throws Exception {
        // the M&C-log shape the cryptolib seeds declare: post-init 2 used / 48 remaining, and a
        // logged event that grows rs by 255 instead of shrinking it by 1
        int[] logCount = {2}, rs = {48};
        autosdls.adapter.ReadoutSUL sut = new autosdls.adapter.ReadoutSUL() {
            @Override public void pre() { logCount[0] = 2; rs[0] = 48; }
            @Override public void post() {}
            @Override public String step(String in) {
                logCount[0]++;
                rs[0] += 255;
                return "OK";
            }
            @Override public Map<String, String> readout() {
                return Map.of("log_count", String.valueOf(logCount[0]), "rs", String.valueOf(rs[0]), "pkt_length", "0");
            }
        };
        RuntimeMonitor monitor = new RuntimeMonitor(sut, PropertyCatalogueTest.catalogue(),
                List.of("PING"), List.of("OK"), Map.of(),
                List.of(new autosdls.adapter.AdapterDescriptor.Invariant("MC-RS-CONSERVATION", "conservation",
                                List.of("rs", "log_count"), null, 0, 50, "rs + log_count must stay 50"),
                        new autosdls.adapter.AdapterDescriptor.Invariant("MC-LOG-BOUND", "bound",
                                List.of("log_count"), null, 50, 0, "write index past the 50-entry log")),
                new PrintStream(PrintStream.nullOutputStream()));
        monitor.pre();
        assertEquals(Map.of(), monitor.invariantDetections(), "post-init readout holds the capacity contract");
        monitor.step("PING");
        var conservation = monitor.invariantDetections().get("MC-RS-CONSERVATION");
        assertTrue(conservation != null, "the first logged event breaks rs + log_count = 50");
        assertEquals(1, conservation.step());
        assertEquals(Map.of("log_count", "3", "rs", "303", "pkt_length", "0"), conservation.readout());
        assertEquals(List.of("PING"), conservation.inputs());
        assertEquals(List.of("OK"), conservation.outputs());
        assertTrue(monitor.invariantDetections().get("MC-LOG-BOUND") == null, "the bound itself still holds at 3");
        monitor.step("PING");
        assertEquals(1, monitor.invariantDetections().size(), "each invariant is recorded once, not per step");
        @SuppressWarnings("unchecked")
        Map<String, Object> tripped = (Map<String, Object>) monitor.stats().get("invariants_tripped");
        assertEquals(1, tripped.size());
        assertEquals(2, ((Number) monitor.stats().get("invariants_monitored")).intValue());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aConformingSutTripsNothing() throws Exception {
        RunConfig c = RunConfig.defaults();
        c.alphabet = Repo.root().resolve("catalogue/alphabet.yaml");
        c.batches = List.of("core");
        c.properties = Repo.root().resolve("catalogue/properties");
        c.schedule = RunConfig.Schedule.per_query;
        LearnRun.Result r = LearnRun.run(Repo.root().resolve("adapters/template"), c, tmp.resolve("t"), "t");
        assertEquals(3, r.model().size());
        assertTrue(r.report().violated().isEmpty());
        Map<String, Object> runtime = (Map<String, Object>) ((Map<String, Object>) r.stats().get("bbc")).get("runtime");
        assertTrue(((Map<String, Object>) runtime.get("tripped")).isEmpty(), runtime.toString());
    }
}
