package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import org.junit.jupiter.api.Test;

class PropertyCatalogueTest {

    static List<PropertySpec> catalogue() throws Exception {
        return PropertyCatalogue.load(Repo.root().resolve("catalogue/properties"));
    }

    static PropertySpec monitor(String name) throws Exception {
        return catalogue().stream().filter(m -> m.monitorName().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void loadsTwentySevenPropertiesAsThirtyNineMonitors() throws Exception {
        List<PropertySpec> all = catalogue();
        assertEquals(39, all.size());
        assertEquals(27, all.stream().map(PropertySpec::propertyId).distinct().count());
        assertEquals(12, all.stream().filter(PropertySpec::isEffectVariant).count());
    }

    @Test
    void parsesTheDfaBlock() throws Exception {
        PropertySpec r = monitor("SA-G5.r");
        assertEquals("SA-G5", r.propertyId());
        assertEquals("SEC", r.klass());
        assertEquals("sa_lifecycle", r.machine());
        assertEquals(List.of("355.1-B-1 §3.3.3.5.2"), r.specRef());
        assertEquals(List.of("CREATE_SA(SPI_1)"), r.requires());
        assertEquals("Unkeyed", r.initial());
        assertEquals("BAD", r.bad());
        // the four lifecycle states, their "KEY_A not Active" (^) copies (gen-properties.py
        // key_scope), the sinks
        assertEquals(List.of("Null", "Unkeyed", "Keyed", "Operational", "Null^", "Unkeyed^", "Keyed^", "Operational^",
                "BAD", "DESYNC"), r.states());
        assertNull(r.transitions().get(0).unlessViolated());
        assertEquals("Null --CREATE_SA(SPI_1)/OK-> Unkeyed", r.transitions().get(0).describe());

        PropertySpec e = monitor("SA-G5.e");
        assertTrue(e.isEffectVariant());
        assertTrue(e.states().contains("Keyed~"));
        assertTrue(e.transitions().stream().anyMatch(t -> "SA-G3.r".equals(t.unlessViolated())));
        assertTrue(e.transitions().stream().anyMatch(t -> t.out() == OutPattern.Any.INSTANCE));
        assertTrue(e.transitions().stream().anyMatch(t -> t.out().equals(new OutPattern.Not("OK"))));

        // DP-1..3 ride the SA tracker: the exact verdict code is only demanded in Operational
        PropertySpec dp1 = monitor("DP-1");
        assertFalse(dp1.isEffectVariant());
        assertEquals("sa_lifecycle", dp1.machine());
        assertEquals("Unkeyed", dp1.initial());
        assertEquals(List.of("PROC_BAD_MAC"), dp1.requires());
        assertTrue(dp1.transitions().stream().anyMatch(t -> t.describe().equals("Operational --PROC_BAD_MAC/!AUTH_FAILED-> BAD")));
        assertTrue(dp1.transitions().stream().anyMatch(t -> t.describe().equals("Unkeyed^ --PROC_BAD_MAC/OK-> BAD")));
        assertFalse(dp1.transitions().stream().anyMatch(t -> t.describe().startsWith("Operational^ --PROC_BAD_MAC/!AUTH_FAILED")));
        PropertySpec mc1 = monitor("MC-1");
        assertEquals("stateless", mc1.machine());
        assertEquals("q0", mc1.initial());
    }

    @Test
    void outPatterns() {
        assertTrue(OutPattern.parse("*").matches("ANYTHING"));
        assertTrue(OutPattern.parse("!OK").matches("ERROR"));
        assertFalse(OutPattern.parse("!OK").matches("OK"));
        assertTrue(OutPattern.parse("OK").matches("OK"));
        assertFalse(OutPattern.parse("OK").matches("ERROR"));
        assertEquals("!OK", OutPattern.parse("!OK").spec());
    }

    @Test
    void applicabilityNeedsATriggerInputInTheRunAlphabet() throws Exception {
        PropertySpec r = monitor("SA-G5.r");
        assertFalse(r.applicable(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)")));
        assertTrue(r.applicable(List.of("CREATE_SA(SPI_1)", "START_SA(SPI_1)")));
    }

    @Test
    void twoPassOrderPutsEveryEffectMonitorLast() throws Exception {
        List<PropertySpec> ordered = PropertyCatalogue.twoPassOrder(catalogue());
        int firstE = -1, lastR = -1;
        for (int i = 0; i < ordered.size(); i++) {
            if (ordered.get(i).isEffectVariant()) { if (firstE < 0) firstE = i; }
            else lastR = i;
        }
        assertTrue(lastR < firstE);
        assertEquals(39, ordered.size());
    }

    @Test
    void parsesAnInlineProperty() {
        List<PropertySpec> ms = PropertyCatalogue.parse(Map.of(
                "id", "T-1", "title", "t", "class", "COMP", "machine", "stateless",
                "spec_ref", List.of("x"), "nl", "n", "ltl", "G(a -> b)",
                "dfa", Map.of("alphabet", Map.of("inputs", List.of("A")),
                        "states", List.of("q0", "BAD"), "initial", "q0", "bad", "BAD",
                        "transitions", List.of(Map.of("from", "q0", "in", "A", "out", "!OK", "to", "BAD")))),
                "inline");
        assertEquals(1, ms.size());
        assertEquals(List.of("A"), ms.get(0).requires()); // defaults to inputs, as the Python does
        assertEquals("G(a -> b)", ms.get(0).ltl());
    }
}
