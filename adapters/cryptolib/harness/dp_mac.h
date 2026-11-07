/* Mapper-side MAC for the per-key data-plane symbols (batch D8, rule dated 2026-11-04 in
 * main.c). Deliberately NOT a call into the SUT: CryptoLib must not protect or verify
 * anything for the frame that tests which key id its own verification honours. libgcrypt is
 * the primitive (the image already links it as CryptoLib's backend; the code under test is
 * CryptoLib, not libgcrypt), called directly by the harness with the mapper's key choice.
 * See dp_mac.c for the byte recipe this mirrors. */
#ifndef DP_MAC_H
#define DP_MAC_H

#include <stddef.h>
#include <stdint.h>

/* CMAC-AES (GCRY_MAC_CMAC_AES) over aad[0..aad_len), key key[0..key_len) (16 or 32 bytes),
 * written truncated to mac_len bytes. Returns 0 on success, nonzero otherwise. */
int dp_cmac_aes(const uint8_t *key, size_t key_len, const uint8_t *aad, size_t aad_len,
                uint8_t *mac, size_t mac_len);

#endif
