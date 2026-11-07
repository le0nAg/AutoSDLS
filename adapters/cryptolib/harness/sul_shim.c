/*
 * SUL shim for NASA CryptoLib. Exposes a flat C ABI so the harness (main.c) never
 * touches CryptoLib's internal structs.
 *
 * This shim only configures CryptoLib and passes bytes through. PDU and frame construction
 * live in ep_build.c (adapter-private) and are driven from main.c.
 *
 * The configuration below is what makes the frames the harness builds acceptable:
 *   - The managed VCID is TC_SDLS_EP_VCID (4), which selects the "no packet
 *     layer / no PUS header" TLV parsing branch, so the TLV command header
 *     sits directly at tc_pdu[0..2].
 *   - TC_NO_FECF / TC_NO_SEGMENT_HDRS mean the raw frame is exactly primary
 *     header (5B) + SPI (2B) [+ SN + MAC on the authenticated carrier] + TLV command PDU.
 *     Under the afl profile (sul_init's afl_profile) every channel has a segment header after the
 *     primary header and an FECF, created by ApplySecurity and checked by ProcessSecurity.
 *   - ignore_sa_state is FALSE by default (sul_init(1)): ProcessSecurity refuses a frame whose SA
 *     is not Operational, the check DP-4 is about. Both carriers are Operational (SA 63 is
 *     configured so below; the clear carrier SA 0 is pre-loaded Unkeyed and main.c arms it with
 *     sul_sa_set_operational under AUTOSDLS_CARRIER=clear), so the EP path is unaffected. The
 *     prototype ran with the check off; AUTOSDLS_SA_STATE=ignore (sul_init(0)) reproduces that.
 *     The carrier is just transport; the SA whose lifecycle is being observed is the one named
 *     inside the EP command PDU.
 *   - EP PDUs are only accepted on SPI_MIN or SPI_MAX. SPI_MIN (0) is CryptoLib's
 *     plaintext carrier as pre-loaded; SPI_MAX (63) is configured here as an
 *     authentication-only carrier (AES-256-CMAC/16, 2-byte ARSN, window 5, key 129) so that
 *     the A2 symbols (bad MAC, stale / future ARSN) have a MAC and a counter to corrupt.
 *   - ignore_anti_replay is FALSE so the carrier counter and the data plane's ARSN are enforced.
 *     SA 0 has no ARSN (arsn_len 0: Crypto_window's zero case, always accepted).
 *   - Data plane (batch D): the pre-loaded EP-testing SA 14 (SPI_1) is plaintext (est 0, ast 0),
 *     i.e. it has no MAC to corrupt and no counter to replay, so configure_data_sa() reshapes it
 *     into the carrier's authentication-only shape (CMAC-AES256/16, 2-byte ARSN, akid KEY_A = 128)
 *     while keeping its pre-loaded lifecycle state (Unkeyed), ekid and GVCID. Its ARSN starts at 1
 *     for the same reason as the carrier's. ApplySecurity picks an SA by the frame's GVCID: the
 *     A0 Start SA PDU (zero-padded data field) binds SA 14 to (tfvn 0, scid 0, vcid 0), so that
 *     channel gets managed parameters here, as does the never-bound channel of APPLY_NO_ACTIVE_SA.
 *     SA 62 is a second copy of that shape, Operational, on KEY_B (132, pre-loaded PreActivation
 *     and never activated by any symbol): the "Operational SA whose key is not Active" of
 *     PROC_WRONG_KEYSTATE. Neither change alters an A-C answer: no EP command reads SA 14's
 *     service type or key ids, and nothing addresses SPI 62.
 *
 *   - Data-plane frame type (sul_init's `frame`, main.c AUTOSDLS_FRAME, catalogue/alphabet.txt
 *     "FRAME TYPE"): the EP carrier is always TC; only the data plane changes. Under SUL_FRAME_TM the
 *     two data-plane channels (SUL_DATA_*, SUL_NOSA_*) are TM channels of fixed length
 *     SUL_TM_FRAME_LEN, without FECF, OCF or secondary header, and SPI_1 / SPI 62 keep their
 *     authentication-only shape. 1.4+ keeps one managed-parameter list per frame type
 *     (Crypto_Config_TM + Crypto_Config_Add_TM_Gvcid_Managed_Parameters). 1.3.1 keeps one list for
 *     every type, looked up by GVCID alone, and its TM ProcessSecurity rejects a TC FECF enum
 *     (crypto_tm.c:1296), so on 1.3.1 those two entries are declared with TM values instead of TC
 *     ones; the carrier channel (0, 3, 4) stays TC either way.
 *
 * MANAGED_SCID, TC_SDLS_EP_VCID, the two carrier SPIs and the data-plane GVCIDs must stay in sync
 * with the scid/vcid/carrier_spi arguments main.c passes to the frame builders.
 */

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "crypto.h"
#include "crypto_config.h"

#include "sul_shim.h"

#define CARRIER_SPI     SPI_MIN
#define MANAGED_SCID    0x0003
#define AUTH_CARRIER_AKID 129   /* Active in the internal key ring, used by no alphabet symbol */
#define DATA_AKID         128   /* KEY_A: the tracked session key, pre-loaded Active */
#define WRONGKEY_AKID     132   /* KEY_B: pre-loaded PreActivation, never activated */
#define DATA_ARSNW        5     /* sa[14].arsnw as pre-loaded; SET_ARSNW(SPI_1) changes it at run time */

static int g_initialized = 0;
static int g_dp_aead     = 0; /* AUTOSDLS_DP=aead: shape_aead for the data-plane SA (set by sul_init) */

/* Snapshot of the M&C globals right after the first Crypto_Init (which logs two STARTUP
 * events). 1.4+ Crypto_Init only writes them when log_count == 0, so a re-init would otherwise
 * keep the previous run's log; 1.3.1 writes them at log_count unconditionally. RESET restores
 * this snapshot before and after Crypto_Init to be total (PROTOCOL.md §4). */
static int                     g_mc_snapshot_taken = 0;
static SDLS_MC_LOG_RPLY_t      g_log_summary0;
static SDLS_MC_DUMP_BLK_RPLY_t g_mc_log0;
static uint8_t                 g_log_count0;

static void put_u16_arsn(SecurityAssociation_t *sa, uint16_t sn)
{
    /* arsn is big-endian over arsn_len bytes; arsn_len is 2 on the carrier. The AEAD shape
     * declares no ARSN (arsn_len 0): the index would underflow the field, so it is a no-op
     * (sul_mint_frame's forcing passes it through untouched). */
    if (sa->arsn_len < 2)
        return;
    memset(sa->arsn, 0, sizeof sa->arsn);
    sa->arsn[sa->arsn_len - 2] = (uint8_t)(sn >> 8);
    sa->arsn[sa->arsn_len - 1] = (uint8_t)(sn & 0xFF);
}

/* The authentication-only shape shared by the carrier and the data-plane SAs: CMAC-AES256/16 on
 * `akid`, 2-byte ARSN with a 1-byte window, no IV, no pad field, all-ones authentication mask.
 * Leaves spi, sa_state, ekid and the GVCID to the caller. */
static void shape_auth_only(SecurityAssociation_t *sa, uint16_t akid, uint8_t arsnw)
{
    sa->est        = 0;
    sa->ast        = 1;
    sa->akid       = akid;
    sa->acs_len    = 1;
    sa->acs        = CRYPTO_MAC_CMAC_AES256; /* 32-byte key like every ring key; HMAC-SHA512 would need 64 */
    sa->ecs_len    = 0;
    sa->ecs        = 0;
    sa->shivf_len  = 0;
    sa->iv_len     = 0;
    sa->shsnf_len  = 2;
    sa->arsn_len   = 2;
    sa->arsnw_len  = 1;
    sa->arsnw      = arsnw;
    sa->shplf_len  = 0;
    sa->stmacf_len = 16;
    sa->abm_len    = ABM_SIZE;
    memset(sa->abm, 0xFF, sizeof sa->abm);
    put_u16_arsn(sa, 1); /* never 0: Crypto_window accepts an all-zero ARSN unconditionally */
}

/* The AEAD shape of the data plane (AUTOSDLS_DP=aead, catalogue "DATA-PLANE PROTECTION"): est=ast=1
 * AES-256-GCM on `ekid`, a 12-byte IV in the security header, NO sequence-number field (anti-
 * replay is the IV window, -23 -> ANTIREPLAY_FAIL), 16-byte tag, all-ones mask. The SA keeps its
 * pre-loaded lifecycle state and GVCID, as in the authentication-only reshape. The ekid names the
 * protection key: on this half of the est/ast service space (355.1-B-1 §3.2.3.2) Rekey's ekid
 * write rebinds the SA, which is exactly what D8 asks the receiver to honour. */
static void shape_aead(SecurityAssociation_t *sa, uint16_t ekid)
{
    sa->est        = 1;
    sa->ast        = 1;
    sa->akid       = 0;
    sa->ekid       = ekid;
    sa->acs_len    = 0;
    sa->acs        = CRYPTO_MAC_NONE;
    sa->ecs_len    = 1;
    sa->ecs        = CRYPTO_CIPHER_AES256_GCM;
    sa->shivf_len  = SUL_IV_LEN;
    sa->iv_len     = SUL_IV_LEN;
    memset(sa->iv, 0, sizeof sa->iv);
    sa->shsnf_len  = 0;
    sa->arsn_len   = 0;
    sa->arsnw_len  = 0;
    sa->arsnw      = DATA_ARSNW; /* the IV window size on this path */
    sa->shplf_len  = 0;
    sa->stmacf_len = 16;
    sa->abm_len    = ABM_SIZE;
    memset(sa->abm, 0xFF, sizeof sa->abm);
}

static int32_t configure_auth_carrier(void)
{
    SecurityAssociation_t *sa = NULL;
    int32_t status = sa_if->sa_get_from_spi(SUL_AUTH_CARRIER_SPI, &sa);
    if (sa == NULL)
    {
        return status != CRYPTO_LIB_SUCCESS ? status : CRYPTO_LIB_ERR_NULL_SA;
    }
    /* The shape of the pre-loaded SA 3 ("TC - Authentication Only"), with CMAC, on the
     * GVCID the managed parameters declare and no other pre-loaded SA uses. */
    sa->spi        = SUL_AUTH_CARRIER_SPI;
    sa->sa_state   = SA_OPERATIONAL;
    sa->ekid       = 0;
    shape_auth_only(sa, AUTH_CARRIER_AKID, SUL_CARRIER_ARSNW);
    sa->gvcid_blk.tfvn  = 0;
    sa->gvcid_blk.scid  = MANAGED_SCID;
    sa->gvcid_blk.vcid  = TC_SDLS_EP_VCID;
    sa->gvcid_blk.mapid = TYPE_TC;
    return CRYPTO_LIB_SUCCESS;
}

/* Data plane: SA 14 keeps its pre-loaded lifecycle state / ekid / GVCID and gets the authenticated
 * shape on KEY_A; SA 62 is the Operational-but-key-not-Active SA of PROC_WRONG_KEYSTATE. */
static int32_t configure_data_sas(void)
{
    SecurityAssociation_t *sa = NULL;
    int32_t status = sa_if->sa_get_from_spi(SUL_DATA_SPI, &sa);
    if (sa == NULL)
    {
        return status != CRYPTO_LIB_SUCCESS ? status : CRYPTO_LIB_ERR_NULL_SA;
    }
    if (g_dp_aead)
        shape_aead(sa, DATA_AKID); /* KEY_A through ekid: the ring key the AEAD mints use */
    else
        shape_auth_only(sa, DATA_AKID, DATA_ARSNW);
#ifdef CRYPTOLIB_V131
    /* Pre-1.4 preloads SA 14 as SA_KEYED; the adapter declares its RESET state as Unkeyed (as 1.5.0
     * preloads it). Force it so the learned A0 lifecycle starts from the same state on both arms. */
    sa->sa_state = SA_UNKEYED;
#endif

    sa = NULL;
    (void)sa_if->sa_get_from_spi(SUL_WRONGKEY_SPI, &sa);
    if (sa == NULL)
    {
        return CRYPTO_LIB_ERR_NULL_SA;
    }
    sa->spi      = SUL_WRONGKEY_SPI;
    sa->sa_state = SA_OPERATIONAL;
    sa->ekid     = 0;
    shape_auth_only(sa, WRONGKEY_AKID, DATA_ARSNW);
    sa->gvcid_blk.tfvn  = 0;
    sa->gvcid_blk.scid  = SUL_NOSA_SCID;
    sa->gvcid_blk.vcid  = 2; /* a channel no frame is ever built for */
    sa->gvcid_blk.mapid = TYPE_TC;
    return CRYPTO_LIB_SUCCESS;
}

static int g_enforce_sa_state = 1;
static int g_afl_profile      = 0;
static int g_frame            = SUL_FRAME_TC;

int32_t sul_init(int enforce_sa_state, int afl_profile, int frame, int dp_aead)
{
    if (g_initialized)
    {
        return CRYPTO_LIB_SUCCESS;
    }
    g_enforce_sa_state = enforce_sa_state;
    g_afl_profile      = afl_profile;
    g_frame            = frame;
    g_dp_aead          = dp_aead;
    const int tm       = frame == SUL_FRAME_TM;
    /* AUTOSDLS_PROFILE=afl (main.c): FECF created and checked, a segment header on every channel, as
     * the AFL++ harness of nasa/CryptoLib PR #442 configures TC. The PUS header stays off. */
    const uint8_t create_fecf = afl_profile ? CRYPTO_TC_CREATE_FECF_TRUE : CRYPTO_TC_CREATE_FECF_FALSE;
    const uint8_t check_fecf  = afl_profile ? TC_CHECK_FECF_TRUE : TC_CHECK_FECF_FALSE;
    const uint8_t has_fecf    = afl_profile ? TC_HAS_FECF : TC_NO_FECF;
    const uint8_t has_seg     = afl_profile ? TC_HAS_SEGMENT_HDRS : TC_NO_SEGMENT_HDRS;

#ifdef CRYPTOLIB_V131
    /* Pre-1.4 CryptoLib folds the TC options into a single 14-argument Crypto_Config_CryptoLib and
     * has no Crypto_Config_TC. Argument order follows crypto.h: ... has_pus_hdr, ignore_sa_state,
     * ignore_anti_replay, unique_sa_per_mapid, crypto_check_fecf, vcid_bitmask, increment_iv. */
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                             IV_INTERNAL, create_fecf, TC_PROCESS_SDLS_PDUS_TRUE, TC_NO_PUS_HDR,
                             enforce_sa_state ? TC_IGNORE_SA_STATE_FALSE : TC_IGNORE_SA_STATE_TRUE,
                             TC_IGNORE_ANTI_REPLAY_FALSE, TC_UNIQUE_SA_PER_MAP_ID_FALSE, check_fecf,
                             0x3F, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
#else
    Crypto_Config_CryptoLib(KEY_TYPE_INTERNAL, MC_TYPE_INTERNAL, SA_TYPE_INMEMORY, CRYPTOGRAPHY_TYPE_LIBGCRYPT,
                             IV_INTERNAL);
    Crypto_Config_TC(create_fecf, TC_PROCESS_SDLS_PDUS_TRUE, TC_NO_PUS_HDR,
                      TC_IGNORE_ANTI_REPLAY_FALSE,
                      enforce_sa_state ? TC_IGNORE_SA_STATE_FALSE : TC_IGNORE_SA_STATE_TRUE,
                      TC_UNIQUE_SA_PER_MAP_ID_FALSE, check_fecf, 0x3F, SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
#endif

    /* The EP carrier channel, the data channel START_SA(SPI_1) binds SA 14 to, and the never-bound
     * channel of APPLY_NO_ACTIVE_SA (Crypto_Shutdown drops the list, so every re-init re-adds them). */
#ifdef CRYPTOLIB_V131
    /* Pre-1.4 uses one GvcidManagedParameters_t for every frame type, with the AOS/OCF fields
     * between the segmentation and set_flag fields (crypto_config_structs.h). */
    const GvcidManagedParameters_t tc_data[] = {
        {0, SUL_DATA_SCID, SUL_DATA_VCID,  has_fecf, AOS_FHEC_NA, AOS_IZ_NA, 0, has_seg, SUL_MAX_FRAME_SIZE, TC_OCF_NA, 1},
        {0, SUL_NOSA_SCID, SUL_NOSA_VCID,  has_fecf, AOS_FHEC_NA, AOS_IZ_NA, 0, has_seg, SUL_MAX_FRAME_SIZE, TC_OCF_NA, 1},
    };
    /* One list for every frame type (header comment): under TM the data channels carry TM values. */
    const GvcidManagedParameters_t tm_data[] = {
        {0, SUL_DATA_SCID, SUL_DATA_VCID, TM_NO_FECF, AOS_FHEC_NA, AOS_IZ_NA, 0, TC_NO_SEGMENT_HDRS, SUL_TM_FRAME_LEN, TM_NO_OCF, 1},
        {0, SUL_NOSA_SCID, SUL_NOSA_VCID, TM_NO_FECF, AOS_FHEC_NA, AOS_IZ_NA, 0, TC_NO_SEGMENT_HDRS, SUL_TM_FRAME_LEN, TM_NO_OCF, 1},
    };
    const GvcidManagedParameters_t *data = tm ? tm_data : tc_data;
    const GvcidManagedParameters_t mps[] = {
        {0, MANAGED_SCID, TC_SDLS_EP_VCID, has_fecf, AOS_FHEC_NA, AOS_IZ_NA, 0, has_seg, SUL_MAX_FRAME_SIZE, TC_OCF_NA, 1},
        data[0],
        data[1],
    };
#else
    const TCGvcidManagedParameters_t mps[] = {
        {0, MANAGED_SCID, TC_SDLS_EP_VCID, has_fecf, has_seg, SUL_MAX_FRAME_SIZE, 1},
        {0, SUL_DATA_SCID, SUL_DATA_VCID, has_fecf, has_seg, SUL_MAX_FRAME_SIZE, 1},
        {0, SUL_NOSA_SCID, SUL_NOSA_VCID, has_fecf, has_seg, SUL_MAX_FRAME_SIZE, 1},
    };
#endif
    int32_t status = CRYPTO_LIB_SUCCESS;
    for (size_t i = 0; i < sizeof mps / sizeof mps[0] && status == CRYPTO_LIB_SUCCESS; i++)
    {
#ifdef CRYPTOLIB_V131
        status = Crypto_Config_Add_Gvcid_Managed_Parameters(mps[i]);
#else
        status = Crypto_Config_Add_TC_Gvcid_Managed_Parameters(mps[i]);
#endif
    }
#ifndef CRYPTOLIB_V131
    if (tm && status == CRYPTO_LIB_SUCCESS)
    {
        /* Anti-replay on, as on TC; VCID is 3 bits on TM. */
        status = Crypto_Config_TM(CRYPTO_TM_CREATE_FECF_FALSE, TM_IGNORE_ANTI_REPLAY_FALSE, TM_CHECK_FECF_FALSE, 0x07,
                                  SA_INCREMENT_NONTRANSMITTED_IV_FALSE);
        const TMGvcidManagedParameters_t tms[] = {
            {0, SUL_DATA_SCID, SUL_DATA_VCID, TM_NO_FECF, SUL_TM_FRAME_LEN, TM_NO_OCF, 1},
            {0, SUL_NOSA_SCID, SUL_NOSA_VCID, TM_NO_FECF, SUL_TM_FRAME_LEN, TM_NO_OCF, 1},
        };
        for (size_t i = 0; i < sizeof tms / sizeof tms[0] && status == CRYPTO_LIB_SUCCESS; i++)
        {
            status = Crypto_Config_Add_TM_Gvcid_Managed_Parameters(tms[i]);
        }
    }
#endif
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }

    /* Restore the M&C log BEFORE Crypto_Init too: 1.3.1's Crypto_Local_Config writes its two STARTUP
     * entries at mc_log.blk[log_count] unconditionally, so re-initialising after a query that left
     * log_count >= 49 wrote past blk[50] from the harness's own RESET (crypto_config.c:721/728). */
    sul_clear_mc();
    status = Crypto_Init();
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }
    if (!g_mc_snapshot_taken)
    {
        g_log_summary0      = log_summary;
        g_mc_log0           = mc_log;
        g_log_count0        = log_count;
        g_mc_snapshot_taken = 1;
    }
    sul_clear_mc();
    status = configure_auth_carrier();
    if (status == CRYPTO_LIB_SUCCESS)
    {
        status = configure_data_sas();
    }
    if (status == CRYPTO_LIB_SUCCESS)
    {
        g_initialized = 1;
    }
    return status;
}

int32_t sul_shutdown(void)
{
    if (!g_initialized)
    {
        return CRYPTO_LIB_SUCCESS;
    }
    g_initialized = 0;
    return Crypto_Shutdown();
}

/* Total reset: tear CryptoLib down and rebuild it from the fixed configuration. */
int32_t sul_reinit(void)
{
    int32_t status = sul_shutdown();
    if (status != CRYPTO_LIB_SUCCESS)
    {
        return status;
    }
    return sul_init(g_enforce_sa_state, g_afl_profile, g_frame, g_dp_aead);
}

/*
 * Feeds one already-built TC frame through CryptoLib's TC ingest path, which
 * dispatches any carried SDLS EP command PDU via
 * Crypto_Process_Extended_Procedure_Pdu -> Crypto_PDU (key mgmt / SA mgmt / M&C).
 */
int32_t sul_send_frame(const uint8_t *frame, int32_t len)
{
    if (!g_initialized)
    {
        return CRYPTO_LIB_ERR_NO_INIT;
    }

    int  len_ingest = len;
    TC_t processed;
    memset(&processed, 0, sizeof(processed));

    int32_t status = Crypto_TC_ProcessSecurity((uint8_t *)frame, &len_ingest, &processed);
#ifdef CRYPTOLIB_V131
    /* Pre-1.4 CryptoLib's EP handlers (Crypto_MC_ping/status/dump, key inventory...) return the
     * number of reply bytes written to the ingest buffer on success, a positive value, whereas
     * 1.4+ returns CRYPTO_LIB_SUCCESS (0). Normalise any positive result to OK so the learned
     * output alphabet matches the 1.5.0 arm; negative error codes are preserved verbatim. */
    if (status > 0)
    {
        status = CRYPTO_LIB_SUCCESS;
    }
#endif
    return status;
}

/*
 * Exposes CryptoLib's own Service Group constant so main.c can assert that the
 * builder's EP_SG_SA_MGMT agrees with the SUT: a mismatch is a loud startup
 * failure instead of a silently wrong learned model.
 */
uint16_t sul_calc_fecf(const uint8_t *frame, int32_t len)
{
    return Crypto_Calc_FECF(frame, len);
}

uint8_t sul_sg_sa_mgmt(void)
{
    return (uint8_t)SG_SA_MGMT;
}

const char *sul_status_string(int32_t code)
{
#ifdef CRYPTOLIB_V131
    /* Pre-1.4 Crypto_Get_Error_Code_Enum_String indexes its 57-entry core table with -code before
     * any range check, so a status <= -57 (e.g. -57 SA_NOT_OPERATIONAL) reads past it. That is a
     * library bug reached only through this formatting call, never from a frame: keep it out of
     * the learned model (under ASan it aborted the harness on every rejected data-plane frame). */
    if (code < -56)
        return "CRYPTO_LIB_ERR_(beyond 1.3.1 string table)";
#endif
    return Crypto_Get_Error_Code_Enum_String(code);
}

/* `report` is CryptoLib's global Telemetry_Frame_Ocf_Fsr_t (crypto.h). Reading it is non-perturbing. */
void sul_fsr(int *alarm, int *bad_sn, int *bad_mac, int *bad_sa, unsigned *last_spi, unsigned *sn)
{
    *alarm    = report.af;
    *bad_sn   = report.bsnf;
    *bad_mac  = report.bmacf;
#ifdef CRYPTOLIB_V131
    /* Pre-1.4 SDLS_FSR_t carries ispif (Invalid SPI Flag) and lspiu, not bsaf/lspi. The bad-SA
     * readout maps onto the invalid-SPI flag - the nearest pre-1.4 equivalent. */
    *bad_sa   = report.ispif;
    *last_spi = report.lspiu;
#else
    *bad_sa   = report.bsaf;
    *last_spi = report.lspi;
#endif
    *sn       = report.snval;
}

/* M&C-log capacity readouts, diagnostics tier (same field names in 1.3.1 and 1.4+):
 * `log_count` is the next-write index into mc_log.blk[LOG_SIZE=50] - Crypto_Init logs two
 * STARTUP events, so the post-init value is 2; `log_summary.rs` is the Remaining Space
 * (post-init 48 = 50 - 2). The per-event bookkeeping increments num_se through a 4-byte
 * increment that spans both uint16 fields (Crypto_increment(&num_se, 4)), so rs grows by 255
 * per logged event instead of shrinking by 1 - the rs>0 append guard never trips; watch
 * log_count for the actual fill. `sdls_frame.hdr.pkt_length` is the ingest buffer's frame
 * length, the field Crypto_Key_update bounds the key list by; 0 in the post-init image, set
 * by every reply-producing M&C handler. All three are plain reads. */
int sul_log_count(void)
{
    return log_count;
}

int sul_log_rs(void)
{
    return log_summary.rs;
}

unsigned sul_sdls_pkt_length(void)
{
    return sdls_frame.hdr.pkt_length;
}

int sul_sa_state(uint16_t spi)
{
    if (!g_initialized || sa_if == NULL)
    {
        return -1;
    }
    /* sa_get_from_spi assigns the pointer before its consistency checks (NULL_ABM, ARSN vs
     * SHSNF...), so a non-success status with a non-NULL pointer still identifies the entry.
     * Only an out-of-range SPI leaves it NULL. This is a readout, not a verdict. */
    SecurityAssociation_t *sa_ptr = NULL;
    (void)sa_if->sa_get_from_spi(spi, &sa_ptr);
    return sa_ptr == NULL ? -1 : sa_ptr->sa_state;
}

int sul_key_state(uint16_t key_id)
{
    if (!g_initialized || key_if == NULL)
    {
        return -1;
    }
    crypto_key_t *k = key_if->get_key(key_id);
    return k == NULL ? -1 : (int)k->key_state;
}

int sul_key_material(uint16_t key_id)
{
    if (!g_initialized || key_if == NULL)
        return 0;
    crypto_key_t *key = key_if->get_key(key_id);
    if (key == NULL || key->key_len != 32)
        return 0;
    uint8_t fill = key->value[0];
    if (fill != 0x5A && fill != 0xA6)
        return 0;
    for (size_t i = 1; i < 32; i++)
        if (key->value[i] != fill)
            return 0;
    return fill == 0x5A ? 1 : 2;
}

int sul_key_value(uint16_t key_id, uint8_t *out, size_t cap)
{
    if (!g_initialized || key_if == NULL)
        return -1;
    crypto_key_t *key = key_if->get_key(key_id);
    if (key == NULL || key->key_len <= 0 || (size_t)key->key_len > cap)
        return -1;
    /* A readout, not a verdict: whatever the ring holds, including a DESTROY-key's zeroed
     * bytes, is what the SUT would MAC with were the id named. */
    memcpy(out, key->value, (size_t)key->key_len);
    return (int)key->key_len;
}

int sul_sa_enc_key_id(uint16_t spi)
{
    if (!g_initialized || sa_if == NULL)
    {
        return -1;
    }
    /* Same readout-not-verdict stance as sul_sa_state: the ekid of the SA's encryption key
     * (0 = the unkeyed seed, i.e. no key named). Scopes the DP guards on the key the SA
     * actually names, not on KEY_A the store entry. */
    SecurityAssociation_t *sa_ptr = NULL;
    (void)sa_if->sa_get_from_spi(spi, &sa_ptr);
    return sa_ptr == NULL ? -1 : (int)sa_ptr->ekid;
}

void sul_clear_mc(void)
{
    memset(&report, 0, sizeof report);
    if (g_mc_snapshot_taken)
    {
        log_summary = g_log_summary0;
        mc_log      = g_mc_log0;
        log_count   = g_log_count0;
    }
}

/* Reset totality for the one SUT global the re-init path does not rebuild: `sdls_frame`
 * (crypto.h, present in every CryptoLib version this adapter builds against) is the TC ingest
 * buffer Crypto_TC_ProcessSecurity parses into, and Crypto_Shutdown/Crypto_Init never clear it.
 * Reply-producing M&C handlers set its hdr.pkt_length, and Crypto_Key_update bounds the key
 * list by that field, so without this a key (de)activation directive is evaluated against the
 * previous query's reply framing. Declared the same in 1.3.1 and 1.4+ headers - no dialect
 * branch. main.c gates this behind AUTOSDLS_RESET_TOTAL to keep r1-r4's behaviour reproducible. */
void sul_clear_sdls_frame(void)
{
    memset(&sdls_frame, 0, sizeof sdls_frame);
}

/* --- per-SA readouts / seed tweaks -------------------------------------------------------- */

/* The SA entry itself (sa_get_from_spi assigns the pointer before its consistency checks). */
static SecurityAssociation_t *sa_entry(uint16_t spi)
{
    SecurityAssociation_t *sa = NULL;
    if (g_initialized && sa_if != NULL)
    {
        (void)sa_if->sa_get_from_spi(spi, &sa);
    }
    return sa;
}

void sul_sa_set_operational(uint16_t spi)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa != NULL)
    {
        sa->sa_state = SA_OPERATIONAL;
    }
}

uint16_t sul_sa_arsn(uint16_t spi)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa == NULL || sa->arsn_len < 2)
    {
        return 0;
    }
    return (uint16_t)((sa->arsn[sa->arsn_len - 2] << 8) | sa->arsn[sa->arsn_len - 1]);
}

void sul_sa_set_arsn(uint16_t spi, uint16_t sn)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa != NULL && sa->arsn_len >= 2)
    {
        put_u16_arsn(sa, sn);
    }
}

/* --- AEAD data plane (AUTOSDLS_DP=aead, catalogue D9) ---------------------------------------- */

int sul_sa_iv_copy(uint16_t spi, uint8_t *out, size_t cap)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa == NULL || sa->iv_len != SUL_IV_LEN || cap < (size_t)SUL_IV_LEN)
    {
        return 0;
    }
    memcpy(out, sa->iv, SUL_IV_LEN);
    return SUL_IV_LEN;
}

void sul_iv_lag(uint16_t spi, const uint8_t *frame, size_t iv_off)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa == NULL || sa->iv_len != SUL_IV_LEN)
    {
        return;
    }
    memcpy(sa->iv, frame + iv_off, SUL_IV_LEN);
    for (int k = SUL_IV_LEN - 1; k >= 0; k--) /* big-endian value minus one, 0 wraps to 0xFF..FF */
    {
        if (sa->iv[k] != 0)
        {
            sa->iv[k]--;
            break;
        }
        sa->iv[k] = 0xFF;
    }
}

int sul_sa_auth_key_id(uint16_t spi)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    return sa == NULL ? -1 : (int)sa->akid;
}

int sul_sa_abm_len(uint16_t spi)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    return sa == NULL ? -1 : (int)sa->abm_len;
}

unsigned sul_sa_arsnw(uint16_t spi)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    return sa == NULL ? 0 : (unsigned)sa->arsnw;
}

/* --- frames minted by CryptoLib's own ApplySecurity ---------------------------------------- */

int32_t sul_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap)
{
    if (!g_initialized)
    {
        return CRYPTO_LIB_ERR_NO_INIT;
    }
    uint8_t *enc     = NULL;
    uint16_t enc_len = 0;
    int32_t  status  = Crypto_TC_ApplySecurity(plain, (uint16_t)plain_len, &enc, &enc_len);
    if (status != CRYPTO_LIB_SUCCESS)
    {
        free(enc);
        return status;
    }
    if (enc == NULL || enc_len > cap)
    {
        free(enc);
        return CRYPTO_LIB_ERROR;
    }
    memcpy(out, enc, enc_len);
    free(enc);
    return (int32_t)enc_len;
}

int32_t sul_mint_frame(uint16_t spi, const uint8_t *plain, int32_t plain_len, uint16_t sn, uint8_t *out, size_t cap)
{
    SecurityAssociation_t *sa = sa_entry(spi);
    if (sa == NULL)
    {
        return CRYPTO_LIB_ERR_NULL_SA;
    }
    uint16_t last = sul_sa_arsn(spi);
    sul_sa_set_arsn(spi, sn); /* ApplySecurity stamps sa->arsn into the frame, then increments it */
    int32_t status = sul_apply_frame(plain, plain_len, out, cap);
    sul_sa_set_arsn(spi, last); /* the "board" side keeps its last accepted value */
    return status;
}

/* --- TM data plane (SUL_FRAME_TM) ----------------------------------------------------------- */

/* TM ApplySecurity works in place on a frame of the managed fixed length: the plaintext already
 * holds the data where the security header ends, and the library writes SPI, SN and MAC into it. */
int32_t sul_tm_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap)
{
    if (!g_initialized)
    {
        return CRYPTO_LIB_ERR_NO_INIT;
    }
    if (plain_len <= 0 || (size_t)plain_len > cap)
    {
        return CRYPTO_LIB_ERROR;
    }
    memcpy(out, plain, (size_t)plain_len);
#ifdef CRYPTOLIB_V131
    int32_t status = Crypto_TM_ApplySecurity(out); /* length = the GVCID's max_frame_size */
#else
    int32_t status = Crypto_TM_ApplySecurity(out, (uint16_t)plain_len);
#endif
    return status == CRYPTO_LIB_SUCCESS ? plain_len : status;
}

int32_t sul_tm_process_frame(const uint8_t *frame, int32_t len)
{
    if (!g_initialized)
    {
        return CRYPTO_LIB_ERR_NO_INIT;
    }
    uint8_t  in[SUL_TM_FRAME_LEN + 64]; /* ProcessSecurity may write its input; PROC_LEN_* may be longer */
    uint16_t out_len = 0;
    if (len < 0 || (size_t)len > sizeof in)
    {
        return CRYPTO_LIB_ERROR;
    }
    memcpy(in, frame, (size_t)len);
#ifdef CRYPTOLIB_V131
    uint8_t *processed = NULL; /* calloc'd by the library once the SA is found; ours to free */
    int32_t  status    = Crypto_TM_ProcessSecurity(in, (uint16_t)len, &processed, &out_len);
    free(processed);
#else
    static TM_t processed;
    memset(&processed, 0, sizeof processed);
    int32_t status = Crypto_TM_ProcessSecurity(in, (uint16_t)len, &processed, &out_len);
#endif
    return status;
}

int32_t sul_data_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap)
{
    return g_frame == SUL_FRAME_TM ? sul_tm_apply_frame(plain, plain_len, out, cap)
                                   : sul_apply_frame(plain, plain_len, out, cap);
}

int32_t sul_data_process_frame(const uint8_t *frame, int32_t len)
{
    return g_frame == SUL_FRAME_TM ? sul_tm_process_frame(frame, len) : sul_send_frame(frame, len);
}

int32_t sul_mint_data_frame(const uint8_t *plain, int32_t plain_len, uint16_t sn, int sender_view, uint8_t *out,
                            size_t cap)
{
    SecurityAssociation_t *sa = sa_entry(SUL_DATA_SPI);
    if (sa == NULL)
    {
        return CRYPTO_LIB_ERR_NULL_SA;
    }
    uint16_t last  = sul_sa_arsn(SUL_DATA_SPI);
    uint8_t  state = sa->sa_state;
    uint8_t  tfvn = sa->gvcid_blk.tfvn, vcid = sa->gvcid_blk.vcid, mapid = sa->gvcid_blk.mapid;
    uint16_t scid = sa->gvcid_blk.scid;
    if (sender_view)
    {
        /* The sender's SA is running and bound to the data channel, whatever the receiver holds:
         * ApplySecurity selects its SA by GVCID, and before START_SA(SPI_1) SA 14 is bound elsewhere. */
        sa->sa_state        = SA_OPERATIONAL;
        sa->gvcid_blk.tfvn  = 0;
        sa->gvcid_blk.scid  = SUL_DATA_SCID;
        sa->gvcid_blk.vcid  = SUL_DATA_VCID;
        sa->gvcid_blk.mapid = TYPE_TC;
    }
    sul_sa_set_arsn(SUL_DATA_SPI, sn);
    int32_t status = sul_data_apply_frame(plain, plain_len, out, cap);
    sul_sa_set_arsn(SUL_DATA_SPI, last);
    sa->sa_state        = state;
    sa->gvcid_blk.tfvn  = tfvn;
    sa->gvcid_blk.scid  = scid;
    sa->gvcid_blk.vcid  = vcid;
    sa->gvcid_blk.mapid = mapid;
    return status;
}

int32_t sul_transmit_frame(const uint8_t *plain, int32_t plain_len, uint16_t *next_sn, uint8_t *out, size_t cap)
{
    uint16_t received = sul_sa_arsn(SUL_DATA_SPI);
    sul_sa_set_arsn(SUL_DATA_SPI, *next_sn);
    int32_t status = sul_data_apply_frame(plain, plain_len, out, cap);
    *next_sn = sul_sa_arsn(SUL_DATA_SPI);
    sul_sa_set_arsn(SUL_DATA_SPI, received);
    return status;
}

/* --- authenticated carrier --------------------------------------------------------------- */

uint16_t sul_carrier_arsn(void)
{
    return sul_sa_arsn(SUL_AUTH_CARRIER_SPI);
}

void sul_carrier_set_arsn(uint16_t sn)
{
    sul_sa_set_arsn(SUL_AUTH_CARRIER_SPI, sn);
}

int32_t sul_mint_auth_frame(const uint8_t *plain, int32_t plain_len, uint16_t sn, uint8_t *out, size_t cap)
{
    return sul_mint_frame(SUL_AUTH_CARRIER_SPI, plain, plain_len, sn, out, cap);
}

int32_t sul_aead_encrypt(uint16_t key_id, const uint8_t iv[12], const uint8_t *in, size_t n,
                         uint8_t *out, uint8_t tag[16])
{
    if (!g_initialized || key_if == NULL || cryptography_if == NULL)
    {
        return CRYPTO_LIB_ERR_NO_INIT;
    }
    crypto_key_t *k = key_if->get_key(key_id);
    if (k == NULL)
    {
        return CRYPTO_LIB_ERR_KEY_ID_ERROR;
    }
    uint8_t ecs = CRYPTO_CIPHER_AES256_GCM;
    uint8_t nonce[12];
    memcpy(nonce, iv, sizeof nonce);
    /* Same call shape as Crypto_Key_verify: encrypt + authenticate, no AAD. */
    return cryptography_if->cryptography_aead_encrypt(out, n, (uint8_t *)in, n, &k->value[0], k->key_len, NULL,
                                                      nonce, sizeof nonce, tag, 16, NULL, 0, CRYPTO_TRUE, CRYPTO_TRUE,
                                                      CRYPTO_FALSE, &ecs, NULL, NULL);
}
