# Unit test of the adapter-private EP builder. The reference codec (adapter-api/codec-c) is a
# TEST-ONLY dependency here: it is the oracle for the A0 bytes, never linked into the harness.
CODEC  ?= ../../../adapter-api/codec-c
CFLAGS ?= -O2 -Wall -Wextra -std=c11
.PHONY: test clean
test: test_ep_build
	./test_ep_build
test_ep_build: ep_build.c ep_build.h test_ep_build.c $(CODEC)/sdlsep_codec.c $(CODEC)/sdlsep_codec.h
	$(CC) $(CFLAGS) -I $(CODEC) -o $@ ep_build.c test_ep_build.c $(CODEC)/sdlsep_codec.c
clean:
	rm -f test_ep_build
