CFLAGS ?= -O2 -Wall -Wextra -std=c11
.PHONY: test clean
test: test_sdlsep_codec
	./test_sdlsep_codec
test_sdlsep_codec: sdlsep_codec.c test_sdlsep_codec.c sdlsep_codec.h
	$(CC) $(CFLAGS) -o $@ sdlsep_codec.c test_sdlsep_codec.c
clean:
	rm -f test_sdlsep_codec
