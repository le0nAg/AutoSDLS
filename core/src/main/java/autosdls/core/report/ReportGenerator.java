package autosdls.core.report;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import autosdls.core.property.Finding;
import autosdls.core.property.PropertySpec;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * The run report of {@code notes/automatic_reporting_format_draft.md}: a Markdown file next to
 * the learned model with a dated header, the learning section (alphabet, model picture,
 * statistics, unexpected behaviours found programmatically), the conformance-testing section,
 * the model-checking section (one entry per rule: natural language, LTL, verdict, witnesses)
 * and the differential section; a {@code _stress.json} written by {@code autosdls stress} adds
 * a repetition-stress section, a {@code _diff.json} written by {@code autosdls diff} fills the
 * differential one. Built only from the files of the run directory
 * ({@code _info.json}, {@code _findings.json}, {@code .dot}) and the property catalogue, so it
 * can be regenerated at any time with {@code autosdls report}.
 */
public final class ReportGenerator {

    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm");
    private static final ObjectMapper JSON = new ObjectMapper();

    private ReportGenerator() {}

    /** Finds the run's model name from the {@code *_info.json} in the directory. */
    public static String modelName(Path runDir) throws IOException {
        try (Stream<Path> s = Files.list(runDir)) {
            List<String> names = s.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith("_info.json")).sorted().toList();
            if (names.size() != 1) {
                throw new IOException(runDir + ": expected exactly one *_info.json, found " + names);
            }
            return names.get(0).substring(0, names.get(0).length() - "_info.json".length());
        }
    }

    /**
     * Writes {@code <runDir>/<name>_report.md} and returns its path. {@code catalogue} supplies
     * the natural-language and LTL text of the rules; it may be empty (verdicts still listed).
     */
    @SuppressWarnings("unchecked")
    public static Path write(Path runDir, String name, Collection<PropertySpec> catalogue) throws IOException {
        Map<String, Object> info = JSON.readValue(runDir.resolve(name + "_info.json").toFile(), new TypeReference<>() {});
        Path findingsFile = runDir.resolve(name + "_findings.json");
        List<Finding> findings = Files.exists(findingsFile)
                ? JSON.readValue(findingsFile.toFile(), new TypeReference<List<Finding>>() {})
                : null;
        Path dot = runDir.resolve(name + ".dot");
        CompactMealy<String, String> model = Files.exists(dot) ? ModelIO.readMealy(dot) : null;
        Map<String, Object> config = (Map<String, Object>) info.getOrDefault("config", Map.of());
        String image = renderImage(runDir, name);

        StringBuilder md = new StringBuilder();
        md.append("# AutoSDLS run report — ").append(str(info.get("adapter"), name)).append("\n\n");
        md.append("- **Date:** ").append(LocalDateTime.now().format(STAMP)).append('\n');
        md.append("- **SUT:** ").append(str(info.get("adapter"), "(no adapter: simulated SUL)")).append('\n');
        md.append("- **Run:** `").append(runDir.toAbsolutePath().normalize()).append("`\n");
        md.append("- **Schedule:** ").append(str(info.get("schedule"), str(config.get("schedule"), "end_only"))).append('\n');
        md.append('\n');

        // ---- Learning (MBT)
        md.append("## Model learning\n\n");
        md.append("**Alphabet:** batches ").append(code(config.get("batches"))).append(", ")
          .append(((List<?>) info.getOrDefault("inputs", List.of())).size()).append(" inputs\n\n");
        List<?> inputs = (List<?>) info.getOrDefault("inputs", List.of());
        for (Object i : inputs) {
            md.append("- `").append(i).append("`\n");
        }
        md.append("\n**Outputs seen:** ").append(code(info.get("outputs_seen"))).append("\n\n");
        if (image != null) {
            md.append("![learned model](").append(image).append(")\n\n");
        } else if (model != null) {
            md.append("_(model picture not rendered: `dot` not available; see `").append(name).append(".dot`)_\n\n");
        }
        md.append("| | |\n|---|---|\n");
        row(md, "Learner", config.get("learner"));
        row(md, "Equivalence oracle", config.get("eq_oracle") + " (max_states " + config.get("max_states") + ")");
        row(md, "States", info.get("automaton_size"));
        row(md, "Rounds", info.get("learning_rounds"));
        row(md, "Resets / symbols (learning)", info.get("resets") + " / " + info.get("symbols"));
        if (info.get("symbols_total") != null) {
            row(md, "Resets / symbols (total, incl. checking)", info.get("resets_total") + " / " + info.get("symbols_total"));
        }
        row(md, "Time", info.get("total_time_s") + " s");
        row(md, "Seed", config.get("seed"));
        md.append('\n');

        if (info.get("repeatability") instanceof Map<?, ?> measurement) {
            md.append("### Observed repeatability\n\n");
            md.append("Before learning, each sampled input word was executed twice from a fresh reset, ")
              .append("comparing complete abstract output sequences.\n\n");
            md.append("| Measurement | Value |\n|---|---|\n");
            row(md, "Status", measurement.get("status"));
            row(md, "Completed / requested pairs", measurement.get("completed_pairs") + " / " + measurement.get("requested_pairs"));
            row(md, "Pairs with conflicting outputs", measurement.get("conflicting_pairs"));
            row(md, "Pairs containing REFUSED / NO_RESPONSE", measurement.get("pairs_with_sink_outputs"));
            row(md, "Estimated pair agreement (0–1)", measurement.get("pair_agreement"));
            row(md, "Measurement reset / symbol attempts", measurement.get("reset_attempts") + " / " + measurement.get("symbol_attempts"));
            row(md, "Measurement time", measurement.get("time_s") + " s");
            row(md, "Sampling", measurement.get("sampling"));
            row(md, "Sampling seed", measurement.get("seed"));
            if (measurement.get("confidence_interval") instanceof Map<?, ?> interval) {
                row(md, "Conditional 95% Hoeffding interval", interval.get("lower") + " .. " + interval.get("upper"));
                md.append("\nThe confidence bound assumes ").append(interval.get("assumptions"))
                  .append(". These assumptions are not established by this experiment; with dependent observations, treat the score as descriptive.\n");
            }
            md.append("\nThe estimate is `agreeing_pairs / completed_pairs`, targeting `E_x[sum_y p_x(y)^2]` ")
              .append("under the stated input distribution. Measurement counters are separate from learning/checking; total time includes measurement. ")
              .append("Evidence: [query outcomes](").append(measurement.get("evidence_file")).append(").\n\n")
              .append("This measures the SUT, harness, abstraction and reset together. ")
              .append("A score of 1 means no disagreement in the sample, not proof of determinism or correct service. ")
              .append("Stable error/sink outputs also agree. Cross-SUT comparisons require matched alphabets, seeds, concrete parameters, ")
              .append("reset conditions and observation semantics. Learned deterministic Mealy machines are deterministic by construction.\n\n");
        }

        md.append("### Unexpected behaviours\n\n");
        List<String> unexpected = model != null ? unexpected(model, inputs, info) : List.of();
        if (unexpected.isEmpty()) {
            md.append("None: every transition answers a mapped status.\n\n");
        } else {
            md.append("Transitions whose output is an unmapped error (`ERROR`, the adapter's `default`) or an adapter sink "
                    + "(`REFUSED`, `NO_RESPONSE`); found on the learned model, not by inspection.\n\n");
            unexpected.forEach(u -> md.append("- ").append(u).append('\n'));
            md.append('\n');
        }
        Map<String, Object> adapterOutputs = (Map<String, Object>) info.get("adapter_outputs");
        if (adapterOutputs != null && !adapterOutputs.isEmpty()) {
            md.append("<details><summary>Adapter output mapping (raw status → abstract output)</summary>\n\n| raw | abstract |\n|---|---|\n");
            adapterOutputs.forEach((k, v) -> md.append("| ").append(k).append(" | `").append(v).append("` |\n"));
            md.append("\n</details>\n\n");
        }

        // ---- Conformance testing
        md.append("## Conformance testing\n\n");
        Map<String, Object> bbcStats = (Map<String, Object>) info.get("bbc");
        Map<String, Object> closure = bbcStats == null ? null : (Map<String, Object>) bbcStats.get("closure");
        Map<String, Object> outcome = (Map<String, Object>) info.getOrDefault("run_outcome", Map.of());
        boolean completed = Boolean.TRUE.equals(outcome.get("final_conformance_completed"));
        md.append("Termination: **").append(str(outcome.get("termination"), "UNKNOWN"))
          .append("**. Final conformance suite completed: **")
          .append(outcome.containsKey("final_conformance_completed") ? completed : "UNKNOWN").append("**. ");
        String holdsQualifier = "holds on recorded model only (completion UNKNOWN)";
        if (completed && !Boolean.FALSE.equals(info.get("evidence_consistent"))) {
            md.append("Equivalence oracle `").append(config.get("eq_oracle")).append("` completed without a counterexample. ");
            if (autosdls.core.learn.EqOracleFactory.isBounded(String.valueOf(config.get("eq_oracle")))) {
                md.append("The state bound is ").append(config.get("max_states"))
                  .append("; any bounded equivalence conclusion assumes a deterministic, resettable implementation, ")
                  .append("a sufficient abstract alphabet, and that implementation state bound. ");
                holdsQualifier = "holds (no counterexample up to " + config.get("max_states") + " states)";
            } else {
                md.append("Testing budget: ").append(config.get("bound")).append("; random testing has no completeness guarantee. ");
                holdsQualifier = "holds on model (random testing, no completeness bound)";
            }
        } else {
            md.append("No implementation-equivalence or security-completeness claim is made. ");
            if (!outcome.isEmpty()) holdsQualifier = "INCONCLUSIVE (final conformance incomplete)";
            if (Boolean.FALSE.equals(info.get("evidence_consistent"))) {
                md.append("Fresh executions disagreed; repeatability is not established. ");
                holdsQualifier = "INCONCLUSIVE (nonrepeatable evidence)";
            }
        }
        if (closure != null) {
            md.append("Readout closure: **").append(closure.get("status")).append("**, fields ")
              .append(code(closure.get("readout_fields"))).append(". ")
              .append("Readout sufficiency is UNPROVEN: equal observations need not imply equal future behaviour. ")
              .append("Closure does not replace independent conformance testing. ");
        }
        md.append(" Counterexamples found: ").append(rounds(info)).append(".\n\n");
        Map<String, Object> readoutLtl = bbcStats == null ? null : (Map<String, Object>) bbcStats.get("readout_ltl");
        if (readoutLtl != null) {
            Map<String, Object> viol = (Map<String, Object>) readoutLtl.getOrDefault("violated", Map.of());
            md.append("Readout LTL step: ").append(readoutLtl.get("clauses_checked")).append(" clauses model-checked over ")
              .append(readoutLtl.get("hypotheses_checked")).append(" hypotheses, ").append(readoutLtl.get("lassos_validated"))
              .append(" lassos validated on the implementation (").append(readoutLtl.get("hypothesis_counterexamples"))
              .append(" refined the model), ").append(viol.size()).append(" monitor(s) with observed safety violations. ")
              .append("Only actual before/after observations establish a violation; no general liveness claim is made.\n\n");
            for (Map.Entry<String, Object> e : viol.entrySet()) {
                Map<String, Object> v = (Map<String, Object>) e.getValue();
                md.append("- `").append(e.getKey()).append("` — evidence ").append(str(v.get("evidence"), "UNKNOWN"))
                  .append(", reproduction ").append(str(v.get("reproduction"), "UNKNOWN"))
                  .append(", on the ").append(v.get("hypothesis_states")).append("-state hypothesis\n");
            }
            if (!viol.isEmpty()) md.append('\n');
            if (readoutLtl.get("inconclusive") instanceof Map<?, ?> gaps && !gaps.isEmpty()) {
                md.append("Readout checks left inconclusive: ").append(code(gaps)).append(".\n\n");
            }
        }
        Map<String, Object> ltsmin = (Map<String, Object>) info.get("ltsmin");
        if (ltsmin != null) {
            long dis = ltsmin.values().stream().map(v -> (Map<String, Object>) v)
                    .filter(v -> "READOUT_ONLY".equals(v.get("agreement")) || "TRACKER_ONLY".equals(v.get("agreement"))).count();
            md.append("LTSmin readout cross-check of the final model: ").append(ltsmin.size()).append(" monitors, ")
              .append(dis == 0 ? "all comparable monitors agree with the tracker DFAs" : dis + " disagreement(s)")
              .append(". This is a model cross-check, not independent evidence of implementation behaviour.\n\n");
        }
        if (info.get("ltsmin_skipped") != null) md.append("Readout cross-check skipped: ").append(info.get("ltsmin_skipped")).append(".\n\n");

        // ---- Model checking
        md.append("## Model checking\n\n");
        Map<String, Object> verdicts = (Map<String, Object>) info.get("property_verdicts");
        if (verdicts == null) {
            md.append("No property check ran (catalogue not found or schedule without checking).\n\n");
        } else {
            Map<String, PropertySpec> specs = new LinkedHashMap<>();
            catalogue.forEach(s -> specs.put(s.monitorName(), s));
            Map<String, Object> bbc = (Map<String, Object>) info.get("bbc");
            Map<String, Object> disproved = bbc == null ? Map.of() : (Map<String, Object>) bbc.getOrDefault("disproved", Map.of());
            List<String> violated = (List<String>) verdicts.getOrDefault("VIOLATED", List.of());
            List<String> holds = (List<String>) verdicts.getOrDefault("HOLDS", List.of());
            List<String> inconclusive = (List<String>) verdicts.getOrDefault("INCONCLUSIVE", List.of());
            List<String> na = (List<String>) verdicts.getOrDefault("NOT_APPLICABLE", List.of());
            md.append("Catalogue `").append(config.get("properties")).append("`: **")
              .append(violated.size()).append(" violated**, ").append(holds.size()).append(" hold, ")
              .append(na.size()).append(" not applicable; ").append(inconclusive.size()).append(" inconclusive.");
            if (bbc != null) {
                md.append(" Black-box checking on every hypothesis: ").append(bbc.get("replay_queries"))
                  .append(" witness replays (").append(bbc.get("replay_symbols")).append(" symbols), ")
                  .append(bbc.get("hypothesis_counterexamples")).append(" spurious witnesses refined the model.");
            }
            md.append("\n\n");

            Map<String, Object> runtime = bbc == null ? null : (Map<String, Object>) bbc.get("runtime");
            Map<String, Object> tripped = runtime == null ? Map.of() : (Map<String, Object>) runtime.getOrDefault("tripped", Map.of());
            if (runtime != null) {
                md.append("Runtime monitor on every query (`per_query`): ").append(runtime.get("steps_monitored")).append(" steps over ")
                  .append(runtime.get("queries")).append(" queries monitored, ").append(tripped.size())
                  .append(" monitor(s) tripped at runtime (observations and differing fresh replays are retained; the query index is the trace log's `#n`).\n\n");
            }
            md.append("| monitor | class | verdict | spec | found on hypothesis |\n|---|---|---|---|---|\n");
            for (String v : violated) {
                Object where = disproved.get(v);
                if (tripped.get(v) instanceof Map<?, ?> t) {
                    where = (where instanceof Map<?, ?> dm ? dm.get("hypothesis_states") + " states; " : "")
                            + "runtime: query #" + t.get("query") + " step " + t.get("step")
                            + ", evidence " + str(t.get("evidence"), Boolean.TRUE.equals(t.get("confirmed")) ? "OBSERVED" : "UNKNOWN")
                            + ", reproduction " + str(t.get("reproduction"), "UNKNOWN");
                }
                verdictRow(md, v, "**VIOLATED**", specs.get(v), where);
            }
            for (String h : holds) {
                verdictRow(md, h, holdsQualifier, specs.get(h), null);
            }
            for (String m : inconclusive) {
                verdictRow(md, m, "INCONCLUSIVE", specs.get(m), null);
            }
            md.append('\n');
            if (!na.isEmpty()) {
                md.append("Not applicable with this alphabet: ").append(String.join(", ", na.stream().map(n -> "`" + n + "`").toList())).append(".\n\n");
            }

            int n = 0;
            List<String> detailed = new ArrayList<>(violated);
            detailed.addAll(inconclusive);
            for (String v : detailed) {
                PropertySpec s = specs.get(v);
                md.append("### Rule ").append(++n).append(" — `").append(v).append("`");
                if (s != null) {
                    md.append(": ").append(s.title());
                }
                md.append("\n\n");
                if (s != null) {
                    md.append("- **Class:** ").append(s.klass()).append(" — ").append(classText(s.klass())).append('\n');
                    md.append("- **Spec:** ").append(String.join("; ", s.specRef())).append('\n');
                    md.append("- **Property:** ").append(s.nl().strip()).append('\n');
                    if (s.ltl() != null) {
                        md.append("- **LTL:** `").append(s.ltl().strip()).append("`\n");
                    }
                }
                Object d = disproved.get(v);
                if (d instanceof Map<?, ?> dm) {
                    md.append("- **Black-box checking:** disproved on the ").append(dm.get("hypothesis_states"))
                      .append("-state hypothesis, first witness `").append(dm.get("witness")).append("`\n");
                }
                md.append("\n**Witnesses**");
                md.append(findings == null ? " (not replayed)" : "").append(":\n\n");
                if (findings != null) {
                    for (Finding f : findings) {
                        if (!f.monitor().equals(v)) {
                            continue;
                        }
                        md.append("- `").append(f.edge()).append("`")
                          .append(f.tag().isEmpty() ? "" : " _(" + f.tag() + ")_")
                          .append(" — evidence **").append(f.evidence()).append("**, reproduction **").append(f.reproduction())
                          .append("**, impact **").append(f.impact()).append("**")
                          .append("\n  `").append(f.trace()).append("`\n");
                        if (f.reproduction() == Finding.Reproduction.DIFFERED) {
                            md.append("  Fresh replay outputs: ").append(code(f.replayOutputs())).append('\n');
                        }
                        if (!f.observations().isEmpty()) {
                            md.append("  Actual readouts (reset, then after each input): ").append(code(f.observations())).append('\n');
                        }
                    }
                }
                md.append('\n');
            }
        }

        // ---- Exploration portfolio (notes/improvements.md item 1), from _info.json's exploration block
        Map<String, Object> exploration = (Map<String, Object>) info.get("exploration");
        if (exploration != null) {
            md.append("## Exploration\n\n");
            md.append("Bounded probes `RESET · access · experiment · continuation` ahead of the conformance tester: ")
              .append(exploration.get("hypotheses_explored")).append(" hypothesis(es) explored, **")
              .append(exploration.get("counterexamples")).append(" confirmed counterexample(s)**, ")
              .append(exploration.get("symbols")).append(" symbols / ").append(exploration.get("resets")).append(" resets")
              .append(Boolean.TRUE.equals(exploration.get("total_budget_exhausted")) ? " (total budget exhausted)" : "")
              .append(". Agreement is within the declared bounds only; it is not an equivalence proof.\n\n");
            Object unresolvedCount = exploration.get("unresolved");
            if (unresolvedCount instanceof Number un && un.intValue() > 0) {
                md.append("> **Unresolved evidence: ").append(un).append(" item(s)** — inconsistent or unfinished confirmations "
                        + "or incomplete probes (see `exploration/").append(name).append("_counterexamples.jsonl`). "
                        + "The run's HOLDS verdicts are qualified as INCONCLUSIVE.\n\n");
            }
            List<Map<String, Object>> rounds = (List<Map<String, Object>>) exploration.getOrDefault("rounds", List.of());
            if (!rounds.isEmpty()) {
                md.append("| hypothesis | states | strategy | status | probes | symbols | mismatches | coverage | counterexample |\n")
                  .append("|---|---|---|---|---|---|---|---|---|\n");
                for (Map<String, Object> r : rounds) {
                    Map<String, Object> cov = (Map<String, Object>) r.getOrDefault("coverage", Map.of());
                    String coverage = cov.get("covered_transitions") + "/" + cov.get("hypothesis_transitions")
                            + (cov.containsKey("covered_pairs") ? ", pairs " + cov.get("covered_pairs") + "/" + cov.get("hypothesis_pairs") : "");
                    Map<String, Object> ce = (Map<String, Object>) r.get("counterexample");
                    String ceText = ce == null ? "" : "`" + String.join(" · ", ((List<?>) ce.get("inputs")).stream().map(Object::toString).toList()) + "`";
                    Map<String, Map<String, Object>> st = (Map<String, Map<String, Object>>) r.getOrDefault("strategies", Map.of());
                    for (Map.Entry<String, Map<String, Object>> e : st.entrySet()) {
                        Map<String, Object> x = e.getValue();
                        boolean found = "COUNTEREXAMPLE_FOUND".equals(x.get("status"));
                        md.append("| H").append(r.get("hypothesis")).append(" | ").append(r.get("states")).append(" | ").append(e.getKey())
                          .append(" | ").append(x.get("status")).append(" | ").append(x.get("probes")).append(" | ").append(x.get("symbols"))
                          .append(" | ").append(x.get("mismatches")).append(" | ").append(coverage).append(" | ")
                          .append(found ? ceText : "").append(" |\n");
                    }
                }
                md.append("\nCoverage counts hypothesis transitions (and adjacent transition pairs) followed with matching outputs "
                        + "during exploration of that hypothesis; it guides selection and is not implementation-state coverage.\n\n");
                for (Map<String, Object> r : rounds) {
                    List<?> cut = (List<?>) r.getOrDefault("generation_cutoff", List.of());
                    Map<?, ?> truncated = (Map<?, ?>) r.getOrDefault("truncated", Map.of());
                    List<?> lowerBound = (List<?>) r.getOrDefault("truncated_lower_bound", List.of());
                    if (cut.isEmpty() && truncated.isEmpty()) continue;
                    md.append("- H").append(r.get("hypothesis")).append(":");
                    if (!cut.isEmpty()) {
                        md.append(" generation budget cut ").append(cut).append(" after ").append(r.get("generation_steps"))
                          .append(" steps (those suites are not exhausted);");
                    }
                    if (!truncated.isEmpty()) {
                        md.append(" candidates dropped by caps ");
                        List<String> parts = new ArrayList<>();
                        truncated.forEach((k, v) -> parts.add(k + " " + (lowerBound.contains(k) ? "≥" : "") + v));
                        md.append(String.join(", ", parts)).append(';');
                    }
                    if (r.get("checkpoints") != null) md.append(" checkpoints ").append(r.get("checkpoints")).append(';');
                    md.setLength(md.length() - 1);
                    md.append('\n');
                }
                md.append('\n');
            }
        }

        // ---- Repetition stress (autosdls stress --json <runDir>/<name>_stress.json)
        Path stressFile = runDir.resolve(name + "_stress.json");
        if (Files.exists(stressFile)) {
            Map<String, Object> stress = JSON.readValue(stressFile.toFile(), new TypeReference<>() {});
            List<Map<String, Object>> divergences = (List<Map<String, Object>>) stress.getOrDefault("divergences", List.of());
            md.append("## Repetition stress\n\n");
            md.append("Self-loop repetition oracle (`autosdls stress`, k = ").append(stress.get("k")).append("): ")
              .append(stress.get("tested")).append(" self-loops repeated on the SUT, **").append(divergences.size())
              .append(" divergence(s)**");
            Object sink = stress.get("skipped_sink");
            if (sink instanceof Number sn && sn.intValue() > 0) {
                md.append(", ").append(sink).append(" sink loops skipped");
            }
            Object drift = stress.get("states_skipped_drift");
            if (drift instanceof Number dn && dn.intValue() > 0) {
                md.append(", ").append(drift).append(" state(s) skipped for replay drift");
            }
            md.append(" (").append(stress.get("steps")).append(" steps / ").append(stress.get("resets")).append(" resets");
            if (stress.get("inputs") != null) {
                md.append("; inputs ").append(code(stress.get("inputs")));
            }
            md.append("; states ").append(code(stress.get("states"))).append("). A divergence is state the Mealy model "
                    + "cannot represent (a counter, a table that fills up): an oracle finding, not a property verdict.\n\n");
            if (!divergences.isEmpty()) {
                md.append("| state | readout | kind | input | expected | got | i | reproduction |\n|---|---|---|---|---|---|---|---|\n");
                for (Map<String, Object> x : divergences) {
                    List<?> access = (List<?>) x.getOrDefault("access", List.of());
                    String acc = access.isEmpty() ? "" : String.join(" · ", access.stream().map(Object::toString).toList()) + " · ";
                    Object cont = x.get("continuation_step");
                    String in = x.get("input") + (cont == null ? "" : " →then " + cont);
                    String repro = str(x.get("reproduction"),
                            "RESET · " + acc + x.get("input") + " × " + x.get("repetitions"));
                    md.append("| s").append(x.get("state")).append(" | ").append(x.get("readout") == null ? "" : x.get("readout"))
                      .append(" | ").append(str(x.get("kind"), "repeat")).append(" | `").append(in).append("` | ").append(x.get("expected")).append(" | ").append(x.get("got"))
                      .append(" | ").append(x.get("repetitions")).append(" | `").append(repro).append("` |\n");
                }
                md.append('\n');
            }
        }

        // ---- Differential (autosdls diff --json <runDir>/<name>_diff.json)
        md.append("## Differential\n\n");
        Path diffFile = runDir.resolve(name + "_diff.json");
        if (!Files.exists(diffFile)) {
            md.append("No differential analysis attached to this run: `autosdls diff <reference.dot> ").append(name)
              .append(".dot --json ").append(diffFile.getFileName()).append("` enumerates the divergences from another model "
                    + "(`make report` then folds them in here).\n");
        } else {
            Map<String, Object> diff = JSON.readValue(diffFile.toFile(), new TypeReference<>() {});
            List<Map<String, Object>> groups = (List<Map<String, Object>>) diff.getOrDefault("groups", List.of());
            md.append("`").append(diff.get("reference")).append("` (reference) vs `").append(diff.get("candidate")).append("` over ")
              .append(((List<?>) diff.getOrDefault("shared_inputs", List.of())).size()).append(" shared inputs");
            List<?> onlyRef = (List<?>) diff.getOrDefault("only_in_reference", List.of());
            List<?> onlyCand = (List<?>) diff.getOrDefault("only_in_candidate", List.of());
            if (!onlyRef.isEmpty()) md.append("; only in the reference: ").append(code(onlyRef));
            if (!onlyCand.isEmpty()) md.append("; only in the candidate: ").append(code(onlyCand));
            md.append(". ");
            if (Boolean.TRUE.equals(diff.get("equivalent"))) {
                md.append("**Equivalent** on the shared alphabet: no divergence over ").append(diff.get("product_states"))
                  .append(" product states.\n\n");
            } else {
                md.append("**").append(diff.get("divergences")).append(" divergence(s)** in ").append(groups.size())
                  .append(" state(s) reached by a common prefix (").append(diff.get("product_states"))
                  .append(" product states explored). One model is the oracle for the other: the first disagreement along "
                        + "each agreeing prefix is listed, nothing after it is compared. Where the standard is silent, a "
                        + "disagreement between two implementations is the finding; where it speaks, the model-checking "
                        + "section above says which side is wrong.\n\n");
                md.append("By input: ").append(code(diff.get("by_input"))).append("\n\n");
                md.append("| after (common prefix) | input | reference | candidate |\n|---|---|---|---|\n");
                for (Map<String, Object> g : groups) {
                    List<?> prefix = (List<?>) g.getOrDefault("prefix", List.of());
                    List<?> outs = (List<?>) g.getOrDefault("prefix_outputs", List.of());
                    StringBuilder pre = new StringBuilder();
                    for (int i = 0; i < prefix.size(); i++) {
                        if (i > 0) pre.append(" · ");
                        pre.append(prefix.get(i)).append('/').append(i < outs.size() ? outs.get(i) : "?");
                    }
                    String prefixText = prefix.isEmpty() ? "ε" : pre.toString();
                    for (Map<String, Object> d : (List<Map<String, Object>>) g.getOrDefault("differences", List.of())) {
                        md.append("| `").append(prefixText).append("` | `").append(d.get("input")).append("` | ")
                          .append(d.get("reference")).append(" | ").append(d.get("candidate")).append(" |\n");
                    }
                }
                md.append('\n');
            }
        }

        // ---- Independent validation (notes/improvements.md item 5)
        md.append("## Validation\n\n");
        List<Path> validations = new java.util.ArrayList<>();
        Path vdir = runDir.resolve("validation");
        if (Files.isDirectory(vdir)) {
            try (var s = Files.list(vdir)) {
                s.map(d -> d.resolve("validation.json")).filter(Files::exists).sorted().forEach(validations::add);
            }
        }
        if (validations.isEmpty()) {
            md.append("`NOT_RUN` — no independent validation of this model was performed. Completing learning or the "
                    + "conformance tester is not model acceptance (`autosdls validate`).\n\n");
        } else {
            md.append("| session | outcome | preflight | reasons |\n|---|---|---|---|\n");
            for (Path v : validations) {
                Map<String, Object> doc = JSON.readValue(v.toFile(), new TypeReference<>() {});
                md.append("| `").append(runDir.relativize(v.getParent())).append("` | `").append(doc.get("outcome")).append("` | ")
                  .append(doc.get("preflight_status")).append(" | ")
                  .append(String.join("; ", (List<String>) doc.getOrDefault("reasons", List.of())).replace("|", "\\|")).append(" |\n");
            }
            md.append('\n');
        }

        Path out = runDir.resolve(name + "_report.md");
        Files.writeString(out, md.toString(), StandardCharsets.UTF_8);
        return out;
    }

    /** Prefers the prettified SVG if the run has one; otherwise renders {@code <name>.svg} with {@code dot}. */
    private static String renderImage(Path runDir, String name) {
        Path pretty = runDir.resolve(name + "_pretty.svg");
        if (Files.exists(pretty)) {
            return pretty.getFileName().toString();
        }
        Path dot = runDir.resolve(name + ".dot");
        Path svg = runDir.resolve(name + ".svg");
        if (!Files.exists(dot)) {
            return null;
        }
        try {
            Process p = new ProcessBuilder("dot", "-Tsvg", "-o", svg.toString(), dot.toString())
                    .redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            if (p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0 && Files.exists(svg)) {
                return svg.getFileName().toString();
            }
        } catch (IOException | InterruptedException e) {
            // no graphviz: the report links the DOT instead
        }
        return null;
    }

    private static <S, T> List<String> unexpected(CompactMealy<String, String> m, List<?> inputs, Map<String, Object> info) {
        List<String> out = new ArrayList<>();
        Object cfgDefault = "ERROR";
        for (Integer s : m.getStates()) {
            for (Object io : inputs) {
                String i = io.toString();
                var t = m.getTransition(s, i);
                if (t == null) {
                    continue;
                }
                String o = m.getTransitionOutput(t);
                if (o.equals(cfgDefault) || PropertySpec.isLostOutput(o)) {
                    out.add("`s" + s + " --" + i + "/" + o + "-> s" + m.getSuccessor(t) + "`");
                }
            }
        }
        return out;
    }

    private static void verdictRow(StringBuilder md, String monitor, String verdict, PropertySpec s, Object disproved) {
        md.append("| `").append(monitor).append("` | ").append(s == null ? "" : s.klass()).append(" | ").append(verdict)
          .append(" | ").append(s == null ? "" : String.join("; ", s.specRef())).append(" | ")
          .append(disproved instanceof Map<?, ?> dm ? dm.get("hypothesis_states") + " states" : disproved instanceof String str ? str : "")
          .append(" |\n");
    }

    private static String classText(String klass) {
        return switch (klass) {
            case "COMP" -> "the standard forbids it (non-conformance)";
            case "SEC" -> "security requirement; exploitability and impact require separate assessment";
            case "BOTH" -> "conformance and security requirements; impact requires separate assessment";
            default -> klass;
        };
    }

    private static Object rounds(Map<String, Object> info) {
        Object r = info.get("learning_rounds");
        return r instanceof Number n ? Math.max(0, n.intValue() - 1) : "?";
    }

    private static void row(StringBuilder md, String k, Object v) {
        md.append("| ").append(k).append(" | ").append(v == null ? "" : v).append(" |\n");
    }

    private static String str(Object o, String dflt) {
        return o == null ? dflt : o.toString();
    }

    private static String code(Object o) {
        return "`" + (o == null ? "" : o) + "`";
    }
}
