# ocaml-sdls adapter image. The image IS the harness: `docker run -i --rm <image>` speaks
# adapter-api/PROTOCOL.md on stdin/stdout.
#
# The library source is a named build context so the harness always builds against the
# checkout you are actually working with (ocaml-sdls is under heavy development):
#   docker build -f adapters/ocaml-sdls/Dockerfile -t autosdls-adapter-ocaml-sdls \
#       --build-context ocaml-sdls=../other-repositories/sdls/ocaml-sdls .
# `make build-adapter name=ocaml-sdls` reads that flag from adapters/ocaml-sdls/docker-build.args.
# A git URL works too: --build-context ocaml-sdls=https://tangled.org/gazagnaire.org/ocaml-sdls
FROM ocaml/opam:ubuntu-24.04-ocaml-5.3 AS builder

# The sdls deps (nox-*, secret, fsm, bytesrw) live in the author's overlay repository; `wire`
# 1.3.0 is tagged upstream but not yet published to any opam repository, so it is pinned by tag.
# Bump WIRE_REF when ocaml-sdls moves on.
ARG WIRE_REF=1.3.0
# BLOCKER (2026-09-15): the overlay's `fsm` depends on `theo`, which is published nowhere
# (not in the overlay, opam-repository, GitHub or tangled). Once you have its source, pass
# --build-arg THEO_SRC=git+https://<host>/<path>#<ref> (or a git+file:// URL) and the build
# pins it; without it `opam install sdls` fails with "Missing dependency: theo".
ARG THEO_SRC=""
RUN opam repo add samoht https://tangled.org/gazagnaire.org/opam-overlay.git && opam update \
    && opam pin add -y -n "wire.${WIRE_REF}" "git+https://github.com/parsimoni-labs/ocaml-wire.git#${WIRE_REF}" \
    && if [ -n "${THEO_SRC}" ]; then opam pin add -y -n theo "${THEO_SRC}"; fi

COPY --from=ocaml-sdls --chown=opam . /src/ocaml-sdls
WORKDIR /src/ocaml-sdls
RUN rm -rf _build && opam pin add -y -n sdls . && opam install -y --deps-only sdls && opam install -y sdls

COPY --chown=opam adapters/ocaml-sdls/harness /src/harness
WORKDIR /src/harness
RUN rm -rf _build && opam exec -- dune build ./sdls_harness.exe 2>&1 \
    && cp _build/default/sdls_harness.exe /home/opam/sdls-harness

FROM ubuntu:24.04
COPY --from=builder /home/opam/sdls-harness /opt/adapter/sdls-harness
ENTRYPOINT ["/opt/adapter/sdls-harness"]
