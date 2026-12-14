/*
 * XMSS Bench: the device's part of a leanXMSS signature (leanEthereum/leanVM, crates/lean_xmss,
 * "leanXMSS:n18:h32:w4v72T147"), with the randomizer search left to the host.
 *
 * In leanXMSS the signer tries randomizers R = R_0 + c, c = 0, 1, ..., until the message digest
 * Keccak-256(R | P | root | FRAME | M | BE32(e)) is a codeword (its 72 two-bit digits sum to 147):
 * about 130,000 trials. The digest's input holds no secret, and R_0 = Keccak-256(SK.prf | P | FRAME |
 * M | BE32(e)) ends up in the signature anyway (as R_0 + c). So the device gives R_0, the host
 * searches c, and the device checks the codeword and opens its one-time key there: one SHAKE256 for
 * the chains' starts and 147 chain steps.
 *
 *   INS 0x20  LOAD    S (32) | P (18) | SK.prf (32) | root (18): a TEST key, sent in the clear.
 *                     The first load binds the app to that public key (P | root) in flash; after it,
 *                     only that key loads, and its leaf record stays through restarts and power cuts.
 *                     Another key needs the app reinstalled, which empties its flash.
 *                     A measuring tool, never for a key that matters.
 *   INS 0x21  START   BE32(e) | M (36)          -> R_0 (18)
 *                     Reserves leaf e for M in flash before R_0 leaves: a host that could have R_0 for
 *                     many messages at one leaf would choose among all their codewords. Refused for a
 *                     leaf below the record's, or for another message at the record's leaf.
 *   INS 0x22  FINISH  BE32(c), c < BOUND         -> nothing; the signature's part is ready
 *                     Refused if the digest under R_0 + c is not a codeword. The c is written to
 *                     flash before any of the signature exists; the same c again gives the same
 *                     signature (a lost answer), another c at that leaf is refused.
 *   INS 0x23  GET     P1 = chunk k              -> bytes 250 k .. of R (18) | the 72 chain values (1296)
 *   INS 0x24  VRF     seed (32): a TEST leanVRF key (leanVM crates/lean_vrf), sent in the clear
 *   INS 0x25  REVEAL  BE32(i)                   -> secret i (36): the 36 bytes at 36 (i mod 1024) of
 *                     SHAKE256("VRF_SECRET" | seed | LE64(i / 1024)); the host holds the tree's path.
 *   INS 0x26  RECORD                            -> the record, all public: bound (1) | used (1) | BE32(e) |
 *                     M (36) | signed (1) | BE32(c)
 *
 * The record here is the simplest one, one leaf that only goes up: enough to time the flash writes
 * that must come before a signature leaves the device, and to show that a restart doesn't undo them.
 */

#include <stdint.h>
#include <string.h>

#include "os.h"
#include "ux.h"
#include "cx.h"
#include "io.h"
#include "parser.h"
#include "glyphs.h"

#define CLA 0xE0
#define N 18
#define V 72
#define TARGET_SUM 147
#define MSG_LEN 36
#define SEED_LEN 32
#define PRF_LEN 32
#define ADRS_LEN 22
#define OUT_LEN (N + V * N)
#define CHUNK 250
/* The host's c must be below 2^21: about 16 admissible ones on average, none with probability e^-16. */
#define BOUND (1u << 21)

#define ADRS_CHAIN 0
#define ADRS_WOTS_PRF 5

#define SW_OK 0x9000
#define SW_BAD_LEN 0x6700
#define SW_NO_STATE 0x6985
#define SW_OTHER_KEY 0x6984
#define SW_LEAF_USED 0x6986
#define SW_NOT_CODEWORD 0x6A80
#define SW_OUT_OF_BOUND 0x6A84
#define SW_BAD_INS 0x6D00
#define SW_BAD_CLA 0x6E00

/* FIPS 205's pure framing of the context: 0 | 26 | "leanXMSS:n18:h32:w4v72T147". */
static const uint8_t FRAME[28] = {0, 26, 'l', 'e', 'a', 'n', 'X', 'M', 'S', 'S', ':', 'n', '1', '8',
                                  ':', 'h', '3', '2', ':', 'w', '4', 'v', '7', '2', 'T', '1', '4', '7'};

UX_STEP_NOCB(ux_ready_step, pnn, {&C_logo, "XMSS Bench", "is ready"});
UX_STEP_NOCB(ux_note_step, bn, {"Test keys only", "never real funds"});
UX_STEP_VALID(ux_exit_step, pb, os_sched_exit(-1), {&C_icon_dashboard_x, "Quit"});
UX_FLOW(ux_main_flow, &ux_ready_step, &ux_note_step, &ux_exit_step, FLOW_LOOP);

static void menu(void) {
    if (G_ux.stack_count == 0) {
        ux_stack_push();
    }
    ux_flow_init(0, ux_main_flow, NULL);
}

/* The leaf record, in flash: the key it belongs to, the last leaf reserved, its message, and the c it
 * was signed with. */
typedef struct {
    uint32_t bound;
    uint8_t pk[2 * N];
    uint32_t used;
    uint32_t e;
    uint8_t msg[MSG_LEN];
    uint32_t signed_;
    uint32_t c;
} record_t;
const record_t N_rec_real __attribute__((aligned(512)));
#define N_rec (*(volatile record_t *) PIC(&N_rec_real))

static struct {
    uint8_t loaded;
    uint8_t seed[SEED_LEN];
    uint8_t pp[N];
    uint8_t prf[PRF_LEN];
    uint8_t root[N];
    uint8_t pending;
    uint32_t e;
    uint8_t msg[MSG_LEN];
    uint8_t r0[N];
    uint8_t ready;
    uint8_t out[OUT_LEN];
    uint8_t vrf_loaded;
    uint8_t vrf_seed[SEED_LEN];
} g;

/* Keccak-f[1600], as in the reference compact implementation (lanes little-endian). */
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const uint8_t ROTC[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                 27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t PILN[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                 15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

#define ROTL64(x, y) (((x) << (y)) | ((x) >> (64 - (y))))

static void keccakf(uint64_t st[25]) {
    uint64_t t, bc[5];
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PILN[i];
            bc[0] = st[j];
            st[j] = ROTL64(t, ROTC[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= RC[r];
    }
}

/* The sponge at rate 136 over an input shorter than the rate (every input here is), padding byte
 * `pad` (0x01 Keccak-256, 0x1F SHAKE256), read to `out_len` bytes. */
static void sponge(const uint8_t *in, size_t len, uint8_t pad, uint8_t *out, size_t out_len) {
    union {
        uint64_t q[25];
        uint8_t b[200];
    } st;
    memset(&st, 0, sizeof(st));
    for (size_t i = 0; i < len; i++) {
        st.b[i] ^= in[i];
    }
    st.b[len] ^= pad;
    st.b[135] ^= 0x80;
    keccakf(st.q);
    for (;;) {
        size_t k = out_len < 136 ? out_len : 136;
        memcpy(out, st.b, k);
        out += k;
        out_len -= k;
        if (out_len == 0) {
            break;
        }
        keccakf(st.q);
    }
}

static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

/* FIPS 205's compressed address at layer 0, tree 0: 0 | 0^8 | type | BE32(e) | BE32(w2) | BE32(w3). */
static void adrs(uint8_t a[ADRS_LEN], uint8_t typ, uint32_t e, uint32_t w2, uint32_t w3) {
    memset(a, 0, 9);
    a[9] = typ;
    be32(a + 10, e);
    be32(a + 14, w2);
    be32(a + 18, w3);
}

/* Th(P, A, x) = the first 18 bytes of Keccak-256(P | A | x), x one 18-byte value: one step of a chain. */
static void chain_step(uint8_t value[N], uint32_t e, uint32_t i, uint32_t j) {
    uint8_t in[N + ADRS_LEN + N], h[32];
    memcpy(in, g.pp, N);
    adrs(in + N, ADRS_CHAIN, e, i, j);
    memcpy(in + N + ADRS_LEN, value, N);
    sponge(in, sizeof(in), 0x01, h, 32);
    memcpy(value, h, N);
}

/* (r + c) mod 2^144, both big-endian. */
static void plus(const uint8_t r[N], uint32_t c, uint8_t out[N]) {
    uint32_t carry = c;
    for (int k = N - 1; k >= 0; k--) {
        uint32_t s = r[k] + (carry & 0xFF);
        out[k] = (uint8_t) s;
        carry = (carry >> 8) + (s >> 8);
    }
}

static const record_t *record(void) {
    return (const record_t *) PIC(&N_rec_real);
}

/* Bytes `from` .. `from + n` of SHAKE256 of an input shorter than the rate. */
static void shake_slice(const uint8_t *in, size_t len, size_t from, uint8_t *out, size_t n) {
    union {
        uint64_t q[25];
        uint8_t b[200];
    } st;
    memset(&st, 0, sizeof(st));
    for (size_t i = 0; i < len; i++) {
        st.b[i] ^= in[i];
    }
    st.b[len] ^= 0x1F;
    st.b[135] ^= 0x80;
    keccakf(st.q);
    size_t pos = 0, end = from + n;
    for (;;) {
        for (size_t k = 0; k < 136; k++) {
            if (pos + k >= from && pos + k < end) {
                out[pos + k - from] = st.b[k];
            }
        }
        pos += 136;
        if (pos >= end) {
            break;
        }
        keccakf(st.q);
    }
}

static int reveal(uint32_t i) {
    uint8_t in[10 + SEED_LEN + 8], secret[36];
    uint64_t b = i / 1024;
    memcpy(in, "VRF_SECRET", 10);
    memcpy(in + 10, g.vrf_seed, SEED_LEN);
    for (int k = 0; k < 8; k++) {
        in[10 + SEED_LEN + k] = (uint8_t) (b >> (8 * k));
    }
    shake_slice(in, sizeof(in), 36 * (size_t) (i % 1024), secret, sizeof(secret));
    for (volatile uint8_t *p = in; p < in + sizeof(in); p++) {
        *p = 0;
    }
    return io_send_response_pointer(secret, sizeof(secret), SW_OK);
}

static int start(const uint8_t *data) {
    uint8_t in[PRF_LEN + N + sizeof(FRAME) + MSG_LEN + 4], h[32];
    uint32_t e = rd32(data);
    const record_t *now = record();
    if (now->used && (e < now->e || (e == now->e && memcmp(now->msg, data + 4, MSG_LEN) != 0))) {
        return io_send_sw(SW_LEAF_USED);
    }
    if (!now->used || e > now->e) {
        /* The leaf is spent for this message before R_0 leaves the device. */
        record_t rec;
        memcpy(&rec, now, sizeof(rec));
        rec.used = 1;
        rec.signed_ = 0;
        rec.c = 0;
        rec.e = e;
        memcpy(rec.msg, data + 4, MSG_LEN);
        nvm_write((void *) &N_rec, &rec, sizeof(rec));
    }
    g.e = e;
    memcpy(g.msg, data + 4, MSG_LEN);
    memcpy(in, g.prf, PRF_LEN);
    memcpy(in + PRF_LEN, g.pp, N);
    memcpy(in + PRF_LEN + N, FRAME, sizeof(FRAME));
    memcpy(in + PRF_LEN + N + sizeof(FRAME), g.msg, MSG_LEN);
    be32(in + PRF_LEN + N + sizeof(FRAME) + MSG_LEN, g.e);
    sponge(in, sizeof(in), 0x01, h, 32);
    memcpy(g.r0, h, N);
    g.pending = 1;
    g.ready = 0;
    return io_send_response_pointer(g.r0, N, SW_OK);
}

static int finish(uint32_t c) {
    uint8_t r[N], in[N + N + N + sizeof(FRAME) + MSG_LEN + 4], d[32], x[V];
    if (c >= BOUND) {
        return io_send_sw(SW_OUT_OF_BOUND);
    }
    plus(g.r0, c, r);
    memcpy(in, r, N);
    memcpy(in + N, g.pp, N);
    memcpy(in + 2 * N, g.root, N);
    memcpy(in + 3 * N, FRAME, sizeof(FRAME));
    memcpy(in + 3 * N + sizeof(FRAME), g.msg, MSG_LEN);
    be32(in + 3 * N + sizeof(FRAME) + MSG_LEN, g.e);
    sponge(in, sizeof(in), 0x01, d, 32);
    uint32_t sum = 0;
    for (int i = 0; i < V; i++) {
        x[i] = (d[i / 4] >> (6 - 2 * (i % 4))) & 3;
        sum += x[i];
    }
    if (sum != TARGET_SUM) {
        return io_send_sw(SW_NOT_CODEWORD);
    }
    const record_t *now = record();
    if (!now->used || now->e != g.e || memcmp(now->msg, g.msg, MSG_LEN) != 0) {
        g.pending = 0;
        return io_send_sw(SW_LEAF_USED);
    }
    if (now->signed_ && now->c != c) {
        return io_send_sw(SW_LEAF_USED);
    }
    if (!now->signed_) {
        /* The c first: from here on this leaf opens at this codeword only, whatever happens next. */
        record_t rec;
        memcpy(&rec, now, sizeof(rec));
        rec.signed_ = 1;
        rec.c = c;
        nvm_write((void *) &N_rec, &rec, sizeof(rec));
    }
    /* The chains' starts: SHAKE256(P | ADRSc(WOTS_PRF, e) | S), 72 values of 18 bytes. */
    uint8_t sin[N + ADRS_LEN + SEED_LEN];
    memcpy(sin, g.pp, N);
    adrs(sin + N, ADRS_WOTS_PRF, g.e, 0, 0);
    memcpy(sin + N + ADRS_LEN, g.seed, SEED_LEN);
    sponge(sin, sizeof(sin), 0x1F, g.out + N, V * N);
    for (volatile uint8_t *p = sin; p < sin + sizeof(sin); p++) {
        *p = 0;
    }
    for (uint32_t i = 0; i < V; i++) {
        for (uint32_t j = 0; j < x[i]; j++) {
            chain_step(g.out + N + N * i, g.e, i, j);
        }
    }
    memcpy(g.out, r, N);
    g.ready = 1;
    return io_send_sw(SW_OK);
}

static int dispatch(const command_t *cmd) {
    if (cmd->cla != CLA) {
        return io_send_sw(SW_BAD_CLA);
    }
    switch (cmd->ins) {
        case 0x20: {
            if (cmd->lc != SEED_LEN + N + PRF_LEN + N || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            uint8_t pk[2 * N];
            memcpy(pk, cmd->data + SEED_LEN, N);
            memcpy(pk + N, cmd->data + SEED_LEN + N + PRF_LEN, N);
            const record_t *now = record();
            if (now->bound && memcmp(now->pk, pk, sizeof(pk)) != 0) {
                return io_send_sw(SW_OTHER_KEY);
            }
            if (!now->bound) {
                record_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.bound = 1;
                memcpy(rec.pk, pk, sizeof(pk));
                nvm_write((void *) &N_rec, &rec, sizeof(rec));
            }
            memcpy(g.seed, cmd->data, SEED_LEN);
            memcpy(g.pp, cmd->data + SEED_LEN, N);
            memcpy(g.prf, cmd->data + SEED_LEN + N, PRF_LEN);
            memcpy(g.root, cmd->data + SEED_LEN + N + PRF_LEN, N);
            g.loaded = 1;
            g.pending = 0;
            g.ready = 0;
            return io_send_sw(SW_OK);
        }
        case 0x26: {
            const record_t *now = record();
            uint8_t out[1 + 1 + 4 + MSG_LEN + 1 + 4];
            out[0] = now->bound ? 1 : 0;
            out[1] = now->used ? 1 : 0;
            be32(out + 2, now->e);
            memcpy(out + 6, now->msg, MSG_LEN);
            out[6 + MSG_LEN] = now->signed_ ? 1 : 0;
            be32(out + 7 + MSG_LEN, now->c);
            return io_send_response_pointer(out, sizeof(out), SW_OK);
        }
        case 0x24:
            if (cmd->lc != SEED_LEN || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            memcpy(g.vrf_seed, cmd->data, SEED_LEN);
            g.vrf_loaded = 1;
            return io_send_sw(SW_OK);
        case 0x25:
            if (cmd->lc != 4 || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            if (!g.vrf_loaded) {
                return io_send_sw(SW_NO_STATE);
            }
            return reveal(rd32(cmd->data));
        case 0x21:
            if (cmd->lc != 4 + MSG_LEN || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            if (!g.loaded) {
                return io_send_sw(SW_NO_STATE);
            }
            return start(cmd->data);
        case 0x22:
            if (cmd->lc != 4 || cmd->data == NULL) {
                return io_send_sw(SW_BAD_LEN);
            }
            if (!g.loaded || !g.pending) {
                return io_send_sw(SW_NO_STATE);
            }
            return finish(rd32(cmd->data));
        case 0x23: {
            size_t at = (size_t) cmd->p1 * CHUNK;
            if (!g.ready || at >= OUT_LEN) {
                return io_send_sw(SW_NO_STATE);
            }
            size_t k = OUT_LEN - at < CHUNK ? OUT_LEN - at : CHUNK;
            return io_send_response_pointer(g.out + at, k, SW_OK);
        }
        default:
            return io_send_sw(SW_BAD_INS);
    }
}

void app_main(void) {
    int input_len = 0;
    command_t cmd;

    io_init();
    menu();

    for (;;) {
        BEGIN_TRY {
            TRY {
                memset(&cmd, 0, sizeof(cmd));
                if ((input_len = io_recv_command()) < 0) {
                    CLOSE_TRY;
                    return;
                }
                if (!apdu_parser(&cmd, G_io_apdu_buffer, input_len)) {
                    io_send_sw(SW_BAD_LEN);
                    CLOSE_TRY;
                    continue;
                }
                if (dispatch(&cmd) < 0) {
                    CLOSE_TRY;
                    return;
                }
            }
            CATCH(EXCEPTION_IO_RESET) {
                THROW(EXCEPTION_IO_RESET);
            }
            CATCH_OTHER(e) {
                io_send_sw(e);
            }
            FINALLY {
            }
            END_TRY;
        }
    }
}
