/* Mapper-side AES-256-GCM for the AEAD data plane (catalogue D9, AUTOSDLS_DP=aead).
 * See dp_aead.c for the frame-layout contract. Libgcrypt is called directly: the SUT's
 * own cryptography backend must never be the minter (dp_mac.c, the D8 precedent). */
#ifndef DP_AEAD_H
#define DP_AEAD_H

#include <stddef.h>
#include <stdint.h>

/* One-shot AES-256-GCM encrypt. key_len must be 32, iv_len 12, tag_len 16 (gettag truncates
 * longer). ct needs pt_len bytes. Returns 0 on success, nonzero on any libgcrypt failure. */
int dp_gcm_aes(const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len,
               const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
               uint8_t *ct, uint8_t *tag, size_t tag_len);

#endif
