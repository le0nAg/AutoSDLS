/*
 * Mapper-side AES-256-GCM, the AEAD counterpart of dp_mac.c. Used only when the campaign
 * parameter AUTOSDLS_DP=aead reshapes the data-plane SA (sul_shim.c shape_aead): the mapper
 * mints AEAD frames itself for the D8 pair and the D9 probes, so the verdicts are about the
 * receiver, never about the SUT's own protect path.
 *
 * Frame layout under the AEAD shape (CryptoLib v1.5.1 crypto_tc.c Crypto_TC_ApplySecurity,
 * :430-478):  TC header (+segment header) | SPI 2 | IV 12 | ciphertext | tag 16 | (FECF)
 *   - the ciphertext is the AEAD encryption of the plain payload;
 *   - the tag follows it at mac_loc = tc_header + seg + SPI + shivf + shsnf + shplf + payload;
 *   - the AAD is the frame prefix THROUGH the IV field (aad_len = tc_header + seg + SPI +
 *     shivf + shsnf + shplf, the payload EXCLUDED on the AEAD path; included only for the
 *     authentication-only path), masked by the SA's ABM, which shape_aead sets all-ones
 *     (Crypto_Prepare_TC_AAD: aad[i] = frame[i] & abm[i] = frame[i]).
 * This file implements only the cipher; the layout is main.c's.
 *
 * Called via libgcrypt directly, like dp_mac.c: independence from the SUT's code paths.
 */
#include <gcrypt.h>

#include "dp_aead.h"

int dp_gcm_aes(const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len,
               const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
               uint8_t *ct, uint8_t *tag, size_t tag_len)
{
    if (key == NULL || iv == NULL || pt == NULL || ct == NULL || tag == NULL)
        return -1;
    if (key_len != 32 || iv_len != 12 || tag_len == 0 || tag_len > 16)
        return -1;
    gcry_cipher_hd_t h;
    if (gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0) != 0)
        return -1;
    int ok = 0;
    do
    {
        if (gcry_cipher_setkey(h, key, key_len) != 0)
            break;
        if (gcry_cipher_setiv(h, iv, iv_len) != 0)
            break;
        if (aad_len > 0 && gcry_cipher_authenticate(h, aad, aad_len) != 0)
            break;
        if (pt_len > 0 && gcry_cipher_encrypt(h, ct, pt_len, pt, pt_len) != 0)
            break;
        if (gcry_cipher_gettag(h, tag, tag_len) != 0)
            break;
        ok = 1;
    } while (0);
    gcry_cipher_close(h);
    return ok ? 0 : -1;
}
