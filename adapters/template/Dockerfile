# Template adapter image. The image IS the harness: `docker run -i --rm <image>` speaks
# adapter-api/PROTOCOL.md on stdin/stdout. Build context is the repository root so the
# shared reference codec under adapter-api/codec-c/ can be COPYed in.
#
#   docker build -f adapters/<name>/Dockerfile -t autosdls-adapter-<name> .
FROM ubuntu:24.04 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY adapter-api/codec-c ./codec-c
COPY adapters/template/harness ./harness
# TODO: build the SUT here, then link the harness against it.
RUN gcc -O2 -Wall -I codec-c -o sdls-harness harness/main.c codec-c/sdlsep_codec.c

FROM ubuntu:24.04
COPY --from=builder /src/sdls-harness /opt/adapter/sdls-harness
ENTRYPOINT ["/opt/adapter/sdls-harness"]
