# AutoSDLS — build, adapter scaffolding and learning entry points.
#
#   make build                          build the core (core/target/autosdls.jar); skips the tests (make test runs them)
#   make add-adapter name=<x> [tracked=true]
#                                       scaffold adapters/<x>/ from adapters/template/
#   make adapter-check name=<x>         run the PROTOCOL.md conformance kit against adapters/<x>
#                                       (adapter=<dir> overrides the directory for every target that
#                                        reads an adapter.yaml, e.g. a private adapter kept outside the repo)
#   make reset-check name=<x> [args="--continuation 'A;B' --history 'C;D' --history 'E'"]
#                                       validate RESET/OBSERVE against adversarial histories: drive a
#                                       history, reset, compare the readout + a valid continuation to a
#                                       fresh process (partial reset / perturbing OBSERVE surface here)
#   make build-adapter name=<x>         docker build adapters/<x>/Dockerfile as autosdls-adapter-<x>
#                                       (+ flags from adapters/<x>/docker-build.args, if present)
#   make learn name=<x> [batches=core] [args="--learner lsharp"]
#                                       learn a model; output under learned-automata/<x>/<timestamp>/
#                                       (args="--schedule per_hypothesis" = black-box checking)
#   make check model=<file.dot> [name=<x>] [args="--initial sa_lifecycle=Null"]
#                                       check the property catalogue against a learned model (exit 1 = violated)
#                                       (name= takes the trackers' initial states from adapters/<x>)
#   make check-ref model=<file.dot>     the Python reference checker, for side-by-side diffs
#   make monitor trace=<file_trace.log> [name=<x>] [args="--json f.json"]
#                                       passive checking: step the catalogue over a recorded trace (one monitor
#                                       per property, reset at every recorded query; exit 1 = a monitor tripped)
#   make ltsmin model=<file.dot> name=<x> [args="--labels f.json"]
#                                       LTSmin cross-check: label the states by OBSERVE readout, model-check the
#                                       readout rendering of every monitor, compare with the tracker verdicts
#                                       (exit 1 on a disagreement; binaries from $LTSMIN_PATH or core/target/ltsmin/v3.0.2/bin)
#   make stress model=<file.dot> name=<x> [args="--k 64 --inputs CREATE_*,OTAR* --json f.json"]
#                                       self-loop repetition oracle: replay each state's access sequence, repeat every
#                                       self-loop input k times, report the first output that departs from the model
#                                       (hidden state / resource leak; exit 1 = a divergence was found)
#   make diff ref=<a.dot> model=<b.dot> [args="--relabel-by-base-name --json <run>/<name>_diff.json"]
#                                       differential analysis: every input the two models answer differently, grouped
#                                       by the common access sequence (exit 1 = divergences; `compare` gives one word)
#   make validate model=<file.dot> name=<x> [args="-c validation.yaml --seed 7 -o <new dir>"]
#                                       independent validation of a frozen model: reset preflight + random/generic/
#                                       structured suites, fresh and uncached on the SUT (notes/improvements.md item 5);
#                                       exit 0 = AGREES_WITHIN_SCOPE, 1 = DISAGREEMENT, 3 = INCONCLUSIVE
#   make report run=<dir>               (re)generate <name>_report.md for a learned-automata run dir
#   make properties                     regenerate catalogue/properties/ from scripts/gen-properties.py
#   make attacks                        validate catalogue/attacks/ and rewrite its index (scripts/check-attacks.py)
#   make explore-bench [seeds=5]        matched-budget comparison of the exploration variants on reference
#                                       fixtures (notes/improvements.md 1.a); core/target/explore-bench/results.{md,json}
#   make validate-bench [seeds=20]      validation strength/cost on frozen correct and wrong candidates of the reference
#                                       fixtures (notes/improvements.md 5.6); core/target/validate-bench/results.{md,json}
#
# Every adapter is a directory under adapters/ holding an adapter.yaml (adapter-api/PROTOCOL.md §5).
# Private adapters are .gitignored by add-adapter unless tracked=true.

JAR      := core/target/autosdls.jar
AUTOSDLS := java -jar $(JAR)
batches  ?= core
adapter  ?= adapters/$(name)

seeds    ?= 5

.PHONY: attacks discover explore-bench validate-bench validate build test add-adapter adapter-check reset-check build-adapter learn check check-ref monitor ltsmin stress diff report properties clean

build:
	mvn -q -B package -DskipTests

test:
	mvn -q -B verify

explore-bench:
	mvn -q -B -pl core -am test -Dtest=ExplorationBenchmark -Dsurefire.failIfNoSpecifiedTests=false -Dbench.seeds=$(seeds)

validate-bench:
	mvn -q -B -pl core -am test -Dtest=ValidationBenchmark -Dsurefire.failIfNoSpecifiedTests=false -Dbench.seeds=$(if $(filter command line,$(origin seeds)),$(seeds),20)

$(JAR):
	$(MAKE) build

add-adapter:
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter-name> required"; exit 1; fi
	@if [ -e "adapters/$(name)" ]; then echo "Error: adapters/$(name) already exists"; exit 1; fi
	@cp -r adapters/template "adapters/$(name)"
	@rm -f "adapters/$(name)/README.md"
	@sed -i 's/^name: template.*/name: $(name)/' "adapters/$(name)/adapter.yaml"
	@sed -i 's/#define ADAPTER_NAME "template"/#define ADAPTER_NAME "$(name)"/' "adapters/$(name)/harness/main.c"
	@sed -i 's#adapters/template/harness#adapters/$(name)/harness#; s/autosdls-adapter-template/autosdls-adapter-$(name)/' "adapters/$(name)/Dockerfile"
	@sed -i 's/^NAME=.*/NAME="$${AUTOSDLS_HARNESS_NAME:-$(name)}"/' "adapters/$(name)/harness/fake-harness.sh"
	@if [ "$(tracked)" != "true" ]; then \
		grep -qx "adapters/$(name)" .gitignore 2>/dev/null || echo "adapters/$(name)" >> .gitignore; \
		echo "adapters/$(name) added to .gitignore (private adapter; pass tracked=true to version it)"; \
	fi
	@echo "Adapter '$(name)' scaffolded under adapters/$(name)/ — next: edit adapter.yaml and harness/main.c,"
	@echo "then 'make adapter-check name=$(name)' (adapter-api/PROTOCOL.md is the contract)."

adapter-check: $(JAR)
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter-name> required"; exit 1; fi
	$(AUTOSDLS) adapter-check "$(adapter)" $(args)

reset-check: $(JAR)
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter-name> required"; exit 1; fi
	$(AUTOSDLS) reset-check "$(adapter)" $(args)

# Extra docker build flags may be kept in adapters/<name>/docker-build.args (one line), e.g. a
# --build-context pointing at a local checkout of the SUT.
build-adapter:
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter-name> required"; exit 1; fi
	docker build -f "adapters/$(name)/Dockerfile" -t "autosdls-adapter-$(name)" \
		$$(cat "adapters/$(name)/docker-build.args" 2>/dev/null) .

learn: $(JAR)
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter-name> required"; exit 1; fi
	$(AUTOSDLS) learn --adapter "$(adapter)" --batches "$(batches)" $(args)

check: $(JAR)
	@if [ -z "$(model)" ]; then echo "Error: model=<learned .dot> required"; exit 1; fi
	$(AUTOSDLS) check "$(model)" $(if $(name),--adapter "$(adapter)",) $(args)

check-ref:
	@if [ -z "$(model)" ]; then echo "Error: model=<learned .dot> required"; exit 1; fi
	python3 scripts/check-properties.py "$(model)" catalogue/properties $(args)

monitor: $(JAR)
	@if [ -z "$(trace)" ]; then echo "Error: trace=<recorded _trace.log> required"; exit 1; fi
	$(AUTOSDLS) monitor "$(trace)" $(if $(name),--adapter "$(adapter)",) $(args)

ltsmin: $(JAR)
	@if [ -z "$(model)" ]; then echo "Error: model=<learned .dot> required"; exit 1; fi
	$(AUTOSDLS) ltsmin "$(model)" $(if $(name),--adapter "$(adapter)",) $(args)

stress: $(JAR)
	@if [ -z "$(model)" ] || [ -z "$(name)" ]; then echo "Error: model=<learned .dot> name=<adapter> required"; exit 1; fi
	$(AUTOSDLS) stress "$(model)" --adapter "$(adapter)" $(args)

discover: $(JAR)
	@if [ -z "$(name)" ]; then echo "Error: name=<adapter> required"; exit 1; fi
	$(AUTOSDLS) discover --adapter "$(adapter)" $(args)

validate: $(JAR)
	@if [ -z "$(model)" ] || [ -z "$(name)" ]; then echo "Error: model=<learned .dot> name=<adapter> required"; exit 1; fi
	$(AUTOSDLS) validate "$(model)" --adapter "$(adapter)" $(args)

diff: $(JAR)
	@if [ -z "$(ref)" ] || [ -z "$(model)" ]; then echo "Error: ref=<reference .dot> model=<candidate .dot> required"; exit 1; fi
	$(AUTOSDLS) diff "$(ref)" "$(model)" $(args)

report: $(JAR)
	@if [ -z "$(run)" ]; then echo "Error: run=<learned-automata run dir> required"; exit 1; fi
	$(AUTOSDLS) report "$(run)" $(args)

properties:
	python3 scripts/gen-properties.py catalogue/properties

attacks:
	python3 scripts/check-attacks.py --write-index

clean:
	mvn -q -B clean
