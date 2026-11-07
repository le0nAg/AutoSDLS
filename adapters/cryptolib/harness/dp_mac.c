/*
 * Mapper-side CMAC for the per-key data-plane symbols (batch D8; rule dated 2026-11-04 in
 * main.c's header). The recipe mirrors what CryptoLib's TC verification computes, pinned from
 * the upstream source (28bb2be, unchanged through v1.5.1):
 *
 *   cryptography_validate_authentication (libgcrypt backend) opens GCRY_MAC_CMAC_AES, sets the
 *   key, writes ONLY the AAD (data_in is copied out but never MACed; crypto_tc.c passes the
 *   payload there, so the payload is authenticated exactly through its AAD copy), then
 *   gcry_mac_verify's the frame's MAC bytes:
 *     aad     = Crypto_Prepare_TC_AAD(frame, aad_len, abm) = frame[i] & abm[i], i < aad_len
 *               (crypto_tc.c:1728, :2223). SA 14's ABM is all-ones, so aad = the raw bytes.
 *     aad_len = tc_header.fl + 1 - fecf_len - stmacf_len   (crypto_tc.c:1702): every frame
 *               byte up to the MAC field, i.e. N - trailer - 16.
 *     key     = the key material of the SA's akid (crypto_tc.c:1573), required ACTIVE
 *               (crypto_tc.c:1777). WHICH id that is, is the question D8 asks.
 *     mac     = first stmacf_len (16) bytes of the CMAC.
 *
 * The ApplySecurity side is symmetric (cryptography_authenticate also writes only the AAD),
 * which is why a SUT-minted frame always matches the SUT's current key binding and can never
 * answer it (the reason this batch exists).
 *
 * The primitive is libgcrypt called directly by the harness: the independence the batch needs
 * is from the SUT's own code paths (key selection, MAC construction, verification), not from
 * the third-party crypto library both sides ultimately rest on.
 */
#include <gcrypt.h>

#include "dp_mac.h"

int dp_cmac_aes(const uint8_t *key, size_t key_len, const uint8_t *aad, size_t aad_len,
                uint8_t *mac, size_t mac_len)
{
    static int inited;
    if (!inited)
    {
        if (gcry_check_version(GCRYPT_VERSION) == NULL)
            return -1;
        gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
        gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
        inited = 1;
    }
    gcry_mac_hd_t hd;
    gcry_error_t   err = gcry_mac_open(&hd, GCRY_MAC_CMAC_AES, 0, NULL);
    if (err != GPG_ERR_NO_ERROR)
        return -1;
    int rc = -1;
    if (gcry_mac_setkey(hd, key, key_len) != GPG_ERR_NO_ERROR)
        goto out;
    if (aad_len > 0 && gcry_mac_write(hd, aad, aad_len) != GPG_ERR_NO_ERROR)
        goto out; /* gcry_mac_write rejects a NULL buffer even at length 0 */
    size_t n = mac_len;
    if (gcry_mac_read(hd, mac, &n) != GPG_ERR_NO_ERROR || n != mac_len)
        goto out;
    rc = 0;
out:
    gcry_mac_close(hd);
    return rc;
}
