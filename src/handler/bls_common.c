/* From LedgerHQ/app-btec (Apache-2.0). */

#include <string.h>

#include "os_io_seproxyhal.h"
#include "os_seed.h"

#include "bls_common.h"

/*
 * An EIP-2333 key of the seed, 32 bytes. The SDK's call asks for a buffer of 64 bytes and clears
 * that many when the derivation fails, so it gets one of its own: handed the 32 bytes of the
 * caller, it would clear what lies after them.
 */
static cx_err_t derive_key(const uint32_t *path, uint8_t path_length, uint8_t out[32]) {
    uint8_t derived[64];
    cx_err_t ret;

    io_seproxyhal_io_heartbeat();
    ret = os_derive_eip2333_no_throw(CX_CURVE_BLS12_381_G1, path, path_length, derived);
    io_seproxyhal_io_heartbeat();
    if (ret == CX_OK) {
        memcpy(out, derived, 32);
    } else {
        explicit_bzero(out, 32);
    }
    explicit_bzero(derived, sizeof(derived));
    return ret;
}

static uint8_t g_sk[DERIVED_KEYS][32];
static uint32_t g_sk_known; /* bit n: g_sk[n] holds the key number n */

cx_err_t get_signing_sk(uint32_t key, cx_ecfp_384_private_key_t *sk) {
    uint8_t raw[48];
    cx_err_t ret;

    if (key >= DERIVED_KEYS) {
        return CX_INVALID_PARAMETER;
    }
    if ((g_sk_known & (1u << key)) == 0) {
        const uint32_t path[] = {PURPOSE, COIN_TYPE, key, 0, 0};
        ret = derive_key(path, 5, g_sk[key]);
        if (ret != CX_OK) {
            return ret;
        }
        g_sk_known |= 1u << key;
    }
    memset(raw, 0, 16);
    memcpy(raw + 16, g_sk[key], 32);
    ret = cx_ecfp_init_private_key_no_throw(CX_CURVE_BLS12_381_G1,
                                            raw,
                                            sizeof(raw),
                                            (cx_ecfp_private_key_t *) sk);
    explicit_bzero(raw, sizeof(raw));
    return ret;
}

void forget_signing_sks(void) {
    explicit_bzero(g_sk, sizeof(g_sk));
    g_sk_known = 0;
}

cx_err_t get_record_key(uint32_t key, uint8_t out[32]) {
    const uint32_t path[] = {PURPOSE, COIN_TYPE, key, 1};

    if (key >= DERIVED_KEYS) {
        return CX_INVALID_PARAMETER;
    }
    return derive_key(path, 4, out);
}
