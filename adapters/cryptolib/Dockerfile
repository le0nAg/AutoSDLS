# Builds NASA CryptoLib from source and the AutoSDLS harness around it. The resulting image IS
# the adapter process: `docker run -i --rm autosdls-adapter-cryptolib` speaks
# adapter-api/PROTOCOL.md on stdin/stdout.
#
#   docker build -f adapters/cryptolib/Dockerfile -t autosdls-adapter-cryptolib .
#   docker build ... --build-arg CRYPTOLIB_REF=<tag>      # pin a CryptoLib tag/commit
#   docker build ... --build-arg SANITIZE=1               # ASan+UBSan build (crashes -> NO_RESPONSE)
#   docker build ... --build-arg HARNESS_DEFS=-DCRYPTOLIB_V131   # v1.3.x API compatibility shims
#
# Build context is the repository root (only adapters/cryptolib/harness is COPYed in: the
# adapter carries its own PDU builder, adapter-api/codec-c is not needed).
FROM ubuntu:24.04 AS builder

ARG CRYPTOLIB_REF=main
# SANITIZE=1 adds -fsanitize=address,undefined to both the CryptoLib build and the harness: a
# memory-safety fault then aborts the process (ASAN_OPTIONS below), which the line protocol reads
# as the NO_RESPONSE sink and the report records as a crashing witness. Empty = a plain build.
ARG SANITIZE=
# Extra -D defines for the harness gcc. -DCRYPTOLIB_V131 selects the pre-1.4 config/FSR API in
# sul_shim.c (Crypto_Config_CryptoLib's 14-arg form, GvcidManagedParameters_t, SDLS_FSR_t.ispif).
ARG HARNESS_DEFS=
# CL_DEBUG=1 builds CryptoLib with -DDEBUG=ON (its *_DEBUG trace blocks). TRIAGE ONLY: the traces
# read memory sized by frame fields, so on malformed input they can fault in code the release build
# does not have, or move a crash. Never use a debug image for learning or verdicts (AGENTS.md rule 5).
ARG CL_DEBUG=
ENV DEBIAN_FRONTEND=noninteractive

# Build tools + libgcrypt20-dev (default crypto backend), matching CryptoLib's own
# support/Dockerfile package set.
RUN apt-get update && apt-get install -y --no-install-recommends \
        autoconf automake build-essential ca-certificates cmake curl gettext git \
        libcurl4-openssl-dev libgcrypt20-dev libmariadb-dev libmariadb-dev-compat libtool make unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN git clone --branch "${CRYPTOLIB_REF}" --depth 1 https://github.com/nasa/CryptoLib.git cryptolib

WORKDIR /src/cryptolib
# One backend per module (crypto, key, SA, M&C) or the stubs abort at runtime. SA_FILE stays
# OFF: an on-disk SA save file would make RESET partial. CRYPTO_EPROC must be ON: it gates the
# Extended Procedures dispatch the adapter drives (status -63 EP_NOT_BUILT otherwise). The flag
# is unknown to pre-1.4 CryptoLib, where EP is always compiled in; cmake ignores it there.
#   SANITIZE=1 -> -fsanitize into CryptoLib's own CFLAGS/LDFLAGS via CMAKE_C_FLAGS.
RUN SAN_FLAGS="$([ -n "$SANITIZE" ] && echo '-fsanitize=address,undefined -fno-omit-frame-pointer -g')"; \
    cmake -DCRYPTO_LIBGCRYPT=ON -DKEY_INTERNAL=ON -DSA_INTERNAL=ON -DMC_INTERNAL=ON -DCRYPTO_EPROC=ON \
        $([ -n "$CL_DEBUG" ] && echo '-DDEBUG=ON') \
        -DCMAKE_C_FLAGS="$SAN_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$SAN_FLAGS" -DCMAKE_SHARED_LINKER_FLAGS="$SAN_FLAGS" . \
    && make -j"$(nproc)"

# Both v1.3.x and v1.5.x set the CMake OUTPUT_NAME to "cryptolib", but place libcryptolib.so in
# different build dirs (repo root vs the src/ subdir). Stage it at a fixed path so the harness
# link and the runtime COPY don't depend on the layout.
RUN set -e; so="$(find /src/cryptolib -name libcryptolib.so -print -quit)"; \
    test -n "$so" || { echo "libcryptolib.so not found after build" >&2; exit 1; }; \
    mkdir -p /out && cp "$so" /out/libcryptolib.so

COPY adapters/cryptolib/harness /src/harness
# dp_mac.c (batch D8) and dp_aead.c (batch D9) link libgcrypt directly: the mapper's own CMAC /
# GCM, never a call into CryptoLib's cryptography_if (see the files' headers). libgcrypt20-dev
# is already in the builder; the runtime image already ships libgcrypt20.
RUN SAN_FLAGS="$([ -n "$SANITIZE" ] && echo '-fsanitize=address,undefined -fno-omit-frame-pointer -g')"; \
    gcc -O2 -Wall $SAN_FLAGS $HARNESS_DEFS -I/src/cryptolib/include -I/src/harness \
        -o /out/sdls-harness \
        /src/harness/main.c /src/harness/sul_shim.c /src/harness/ep_build.c /src/harness/dp_mac.c /src/harness/dp_aead.c \
        -L/out -lcryptolib -lgcrypt

# --- Runtime image -----------------------------------------------------------
FROM ubuntu:24.04
ARG SANITIZE=
ENV DEBIAN_FRONTEND=noninteractive
# libasan/libubsan are only needed for a sanitized build; harmless otherwise.
RUN apt-get update && apt-get install -y --no-install-recommends libcurl4 libgcrypt20 libmariadb3 \
        $([ -n "$SANITIZE" ] && echo libasan8 libubsan1) \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/libcryptolib.so /opt/cryptolib/libcryptolib.so
COPY --from=builder /out/sdls-harness /opt/cryptolib/sdls-harness
ENV LD_LIBRARY_PATH=/opt/cryptolib
# abort_on_error makes a fault kill the process (NO_RESPONSE sink) rather than print-and-continue;
# the report goes to stderr, which the run log captures. detect_leaks for the leak-class CVEs.
# halt_on_error for UBSan likewise. No effect on a non-sanitized binary.
ENV ASAN_OPTIONS=abort_on_error=1:detect_leaks=1:exitcode=134
ENV UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
ENTRYPOINT ["/opt/cryptolib/sdls-harness"]
