# Unit test of the adapter-private EP builder. The reference codec (adapter-api/codec-c) is a
# TEST-ONLY dependency here: it is the oracle for the A0 bytes, never linked into the harness.
# test_dp_mac / test_dp_aead need libgcrypt (same primitive the Docker image links for the D8
# per-key mint and the D9 AEAD mint); they report SKIP when the headers are absent so the rest
# still runs.
CODEC  ?= ../../../adapter-api/codec-c
CFLAGS ?= -O2 -Wall -Wextra -std=c11
GCRYPT_CFLAGS := $(shell pkg-config --cflags libgcrypt 2>/dev/null)
GCRYPT_LIBS   := $(shell pkg-config --libs libgcrypt 2>/dev/null || echo -lgcrypt)
HAS_GCRYPT    := $(shell test -f /usr/include/gcrypt.h -o -f /usr/local/include/gcrypt.h && echo yes)
.PHONY: test clean
test: test_ep_build
	./test_ep_build
	@if [ "$(HAS_GCRYPT)" = yes ]; then $(MAKE) test_dp_mac && ./test_dp_mac && \
	 $(MAKE) test_dp_aead && ./test_dp_aead; \
	 else echo "SKIP test_dp_mac+test_dp_aead: libgcrypt headers not found (runs in the Docker image)"; fi
test_ep_build: ep_build.c ep_build.h test_ep_build.c $(CODEC)/sdlsep_codec.c $(CODEC)/sdlsep_codec.h
	$(CC) $(CFLAGS) -I $(CODEC) -o $@ ep_build.c test_ep_build.c $(CODEC)/sdlsep_codec.c
test_dp_mac: dp_mac.c dp_mac.h test_dp_mac.c
	$(CC) $(CFLAGS) $(GCRYPT_CFLAGS) -o $@ dp_mac.c test_dp_mac.c $(GCRYPT_LIBS)
test_dp_aead: dp_aead.c dp_aead.h test_dp_aead.c
	$(CC) $(CFLAGS) $(GCRYPT_CFLAGS) -o $@ dp_aead.c test_dp_aead.c $(GCRYPT_LIBS)
clean:
	rm -f test_ep_build test_dp_mac test_dp_aead
