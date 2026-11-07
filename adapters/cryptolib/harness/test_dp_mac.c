/* KAT for the mapper-side CMAC (dp_mac.c). Vector provenance: generated 2026-11-04 with
 * OpenSSL 3.5.9 (dgst -mac cmac) and independently reproduced with Python cryptography
 * 46.0.7 (hazmat CMAC); both implementations agree on all three. Vector 2 is additionally
 * RFC 4493 example 2 verbatim, which is what validates both generators. Vector 3 is the
 * real D8 shape: a 32-byte ring key (the OTAR 0x5A fill) over the 8-byte DATA_PAYLOAD. */
#include <stdio.h>
#include <string.h>

#include "dp_mac.h"

static int failures;

static void check(const char *name, const uint8_t *key, size_t key_len, const uint8_t *msg,
                  size_t msg_len, const char *expect_hex)
{
    uint8_t mac[16];
    char    got_hex[33];
    if (dp_cmac_aes(key, key_len, msg, msg_len, mac, sizeof mac) != 0)
    {
        printf("FAIL %s: dp_cmac_aes error\n", name);
        failures++;
        return;
    }
    for (size_t i = 0; i < sizeof mac; i++)
        sprintf(got_hex + 2 * i, "%02x", mac[i]);
    if (strcmp(got_hex, expect_hex) != 0)
    {
        printf("FAIL %s: got %s want %s\n", name, got_hex, expect_hex);
        failures++;
    }
    else
        printf("ok   %s\n", name);
}

int main(void)
{
    static const uint8_t k128[]  = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t ex2[]   = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
    static const uint8_t aad[]   = {0xC0, 0xFF, 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05};
    uint8_t              k256[32];
    memset(k256, 0x5A, sizeof k256); /* the OTAR fill, all 32 bytes */

    check("AES-128 empty (RFC 4493 ex.1 tag)", k128, sizeof k128, NULL, 0,
          "bb1d6929e95937287fa37d129b756746");
    check("AES-128 RFC 4493 ex.2", k128, sizeof k128, ex2, sizeof ex2,
          "070a16b46b4d4144f79bdd9dd04a287c");
    check("AES-256 OTAR fill over DATA_PAYLOAD", k256, sizeof k256, aad, sizeof aad,
          "7047e2e5c8453aeb2201e9628e33c1f5");

    if (failures == 0)
        printf("test_dp_mac: all vectors passed\n");
    return failures == 0 ? 0 : 1;
}
