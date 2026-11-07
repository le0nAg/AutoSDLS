/*
 * KAT for dp_gcm_aes: NIST GCM test cases 13 and 16 (AES-256, McGrew/Viega appendix B).
 * Same key, IV and plaintext in both; case 13 has no AAD, case 16 has a 20-byte AAD. GCM
 * ciphers the plaintext identically either way (the first CT block is shared) while the tag
 * differs, which is exactly the property the D9 mints lean on (the AAD must bind the frame
 * prefix). Expected values cross-checked against an independent implementation (OpenSSL via
 * Python's AESGCM), which itself reproduces the published case-16 tag.
 *
 *   cc -o test_dp_aead test_dp_aead.c dp_aead.c $(pkg-config --cflags --libs gcrypt) && ./test_dp_aead
 */
#include <stdio.h>
#include <string.h>

#include "dp_aead.h"

static int hex_ok(const uint8_t *got, const char *want, size_t n, const char *what)
{
    for (size_t i = 0; i < n; i++)
    {
        unsigned b;
        if (sscanf(want + 2 * i, "%2x", &b) != 1 || got[i] != (uint8_t)b)
        {
            printf("FAIL %s byte %zu: got %02x want %.2s\n", what, i, got[i], want + 2 * i);
            return 0;
        }
    }
    return 1;
}

int main(void)
{
    static const uint8_t key[32] = {
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    };
    static const uint8_t iv[12] = {0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88};
    static const uint8_t aad[20] = {0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
                                    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xab, 0xad, 0xda, 0xd2};
    static const char pt_hex[] =
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    uint8_t pt[60], ct[60], tag13[16], tag14[16];
    for (size_t i = 0; i < sizeof pt; i++)
    {
        unsigned b;
        if (sscanf(pt_hex + 2 * i, "%2x", &b) != 1)
        {
            puts("FAIL test vector parse");
            return 1;
        }
        pt[i] = (uint8_t)b;
    }

    /* case 13: no AAD */
    if (dp_gcm_aes(key, sizeof key, iv, sizeof iv, NULL, 0, pt, sizeof pt, ct, tag13, sizeof tag13) != 0)
    {
        puts("FAIL case 13 encrypt");
        return 1;
    }
    /* case 16: the 20-byte AAD */
    if (dp_gcm_aes(key, sizeof key, iv, sizeof iv, aad, sizeof aad, pt, sizeof pt, ct, tag14, sizeof tag14) != 0)
    {
        puts("FAIL case 16 encrypt");
        return 1;
    }

    int ok = 1;
    ok &= hex_ok(ct, "522dc1f099567d07f47f37a32a84427d", 16, "case 16 first CT block (shared with 13)");
    ok &= hex_ok(tag13, "eb9f796c8d356fc31a8433884b696f4f", 16, "case 13 tag");
    ok &= hex_ok(tag14, "76fc6ece0f4e1768cddf8853bb2d551b", 16, "case 16 tag");
    if (memcmp(tag13, tag14, 16) == 0)
    {
        puts("FAIL AAD does not differentiate the tag");
        ok = 0;
    }
    puts(ok ? "test_dp_aead: ok" : "test_dp_aead: FAILURES");
    return ok ? 0 : 1;
}
