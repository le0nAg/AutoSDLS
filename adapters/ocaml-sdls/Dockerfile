# ocaml-sdls adapter image. The image IS the harness: `docker run -i --rm <image>` speaks
# adapter-api/PROTOCOL.md on stdin/stdout.
#
# The library source is a named build context so the harness always builds against the
# checkout you are actually working with (ocaml-sdls is under heavy development):
#   docker build -f adapters/ocaml-sdls/Dockerfile -t autosdls-adapter-ocaml-sdls \
#       --build-context ocaml-sdls=../other-repositories/sdls/ocaml-sdls .
# `make build-adapter name=ocaml-sdls` reads that flag from adapters/ocaml-sdls/docker-build.args.
# A git URL works too: --build-context ocaml-sdls=https://tangled.org/gazagnaire.org/ocaml-sdls
# OCaml 5.4: the overlay's nox-cbor requires ocaml >= 5.4 (2026-10-16). Base pinned by digest (2026-10-21)
# so a rebuild does not silently move to a newer image.
FROM ocaml/opam:ubuntu-24.04-ocaml-5.4@sha256:d0a57e8df91ee9be6b84f1c1dd870961549ce93e2c2f1932db5e1414a27178ab AS builder

# The sdls deps (nox-*, secret, fsm, bytesrw) live in the author's overlay repository; `wire`
# 1.3.0 is tagged upstream but not yet published to any opam repository, so it is pinned by tag.
# Bump WIRE_REF when ocaml-sdls moves on.
ARG WIRE_REF=1.3.0
# The overlay's `fsm` depends on `theo` (BDDs with theories, used by fsm's lib/guard.ml), which is
# in no opam repository. It is public at github.com/vouillon/theo (MIT; found 2026-10-16 via the
# ocaml-fsm README), so the build pins it from there. Override with
# --build-arg THEO_SRC=git+https://<host>/<path>#<ref>; empty = no pin ("Missing dependency: theo").
# Pinned to its 2026-10-05 head (unchanged on 2026-10-16) so rebuilds stay reproducible.
ARG THEO_SRC="git+https://github.com/vouillon/theo.git#21fe806"
# The overlay tracks fsm's main branch, whose alphabet API changed after 2026-10-16 (`~direct` /
# `~control` labels gone): sdls c581889 no longer builds against it (2026-10-21). Pin fsm to its
# 2026-10-16 head, the one the working 10-16 image was built with. Empty = the overlay's main.
ARG FSM_SRC="git+https://tangled.org/gazagnaire.org/ocaml-fsm#bfa4daa"
RUN opam repo add samoht https://tangled.org/gazagnaire.org/opam-overlay.git && opam update \
    && opam pin add -y -n "wire.${WIRE_REF}" "git+https://github.com/parsimoni-labs/ocaml-wire.git#${WIRE_REF}" \
    && if [ -n "${THEO_SRC}" ]; then opam pin add -y -n theo "${THEO_SRC}"; fi \
    && if [ -n "${FSM_SRC}" ]; then opam pin add -y -n fsm "${FSM_SRC}"; fi

COPY --from=ocaml-sdls --chown=opam . /src/ocaml-sdls
WORKDIR /src/ocaml-sdls
# nox-crypto lists `keyed` and `cmac` (and others) as dune private_modules while re-exporting them
# from crypto.mli (`module Keyed = Keyed`): fine inside the author's workspace, but a consumer of
# the installed package fails with "Crypto.Keyed is an alias for module Crypto__Keyed, which is
# missing" (sdls lib/hmac.ml, lib/cmac.ml). Workaround, visibility only (no code change): pin
# nox-crypto to a copy without the private_modules stanza. NOX_CRYPTO_FIX="" disables it.
ARG NOX_CRYPTO_FIX=1
RUN if [ -n "${NOX_CRYPTO_FIX}" ]; then \
        git clone -q --depth 1 https://tangled.org/gazagnaire.org/ocaml-crypto /home/opam/nox-crypto \
        && perl -0pi -e 's/\n \(private_modules[^)]*\)//' /home/opam/nox-crypto/lib/dune \
        && ! grep -q private_modules /home/opam/nox-crypto/lib/dune \
        && opam pin add -y -n -k path nox-crypto /home/opam/nox-crypto; fi
RUN rm -rf _build && opam pin add -y -n sdls . && opam install -y --deps-only sdls && opam install -y sdls

COPY --chown=opam adapters/ocaml-sdls/harness /src/harness
WORKDIR /src/harness
RUN rm -rf _build && opam exec -- dune build ./sdls_harness.exe 2>&1 \
    && cp _build/default/sdls_harness.exe /home/opam/sdls-harness

FROM ubuntu:24.04
COPY --from=builder /home/opam/sdls-harness /opt/adapter/sdls-harness
ENTRYPOINT ["/opt/adapter/sdls-harness"]
