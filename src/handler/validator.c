/*
 * Ethereum validator duties signed inside the device.
 *
 * - The signing root is computed here from the duty's fields. The host never gives a root.
 * - The slashing record (EIP-3076, minimal strategy) is written to flash before the signature
 *   is made. It has two copies, each on a flash page of its own, and a write goes over the older
 *   one: a write cut by a power loss leaves the latest copy readable, and the signature was not
 *   made yet. A key with no copy left to read signs no vote and no block.
 * - Automatic signing has to be enabled on the device, for one network that it shows.
 * - A voluntary exit needs a press each time, and so does a deposit, whose withdrawal credentials
 *   the screen shows. A builder registration, and since Gloas a proposer's preferences, are signed
 *   only for the fee recipient and gas limit that were approved on the device. A payload envelope
 *   is signed only for a payload the validator built itself.
 * - Every other duty gets its own domain here, so none of them can come out as a block or a vote.
 * - A key share can be imported, encrypted to a key made in the device. The device shows what it
 *   imports and from which point it will sign, and asks. A slot then signs every duty like a key.
 * - A key derived here signs nothing until it is started on the device. Exporting its record
 *   stops it first, and the app takes back only an export that carries its own tag: this is how
 *   a record crosses an update, which empties the app's memory.
 */

#include <string.h>

#include "cx.h"
#include "os.h"
#include "ox_bls.h"

#include "format.h"
#include "io.h"

#include "../sw.h"
#include "../types.h"
#include "../ui/display.h"
#include "bls_common.h"
#include "get_pk.h"
#include "validator.h"

#define MAX_KEYS DERIVED_KEYS
/* Key numbers from MAX_KEYS up are the slots of imported key shares. */
#define MAX_SHARES 4
#define SLOTS      (MAX_KEYS + MAX_SHARES)
/* MAX_VALIDATORS_PER_COMMITTEE, and the same times MAX_COMMITTEES_PER_SLOT since Electra. */
#define LIMIT_BITS         2048
#define LIMIT_BITS_ELECTRA 131072

typedef struct {
    uint32_t seq;
    uint8_t has_block;
    uint8_t has_attestation;
    uint8_t pad[2];
    uint64_t block_slot;
    uint64_t source;
    uint64_t target;
    uint32_t check;
    uint32_t pad2;
} mark_t;

typedef struct {
    uint8_t present;
    uint8_t index;        /* which share of the key: 1, 2, 3... */
    uint8_t secret[32];   /* big endian */
    uint8_t group_pk[48]; /* the validator's public key */
} share_t;

/*
 * The flash is written a page at a time: 512 bytes on the Nano S Plus, the Flex and the Stax, 256
 * on the Nano X (PAGE_SIZE in the SDK's linker scripts). A write cut by a power loss can leave
 * its whole page unreadable, with everything else that the page holds. So whatever is written at
 * a moment of its own has pages to itself: the settings, the import key, the states of the
 * derived keys, the mark that a key has started, each share, and each of the two copies of each
 * record.
 */
#define FLASH_PAGE 512

/*
 * The states of the derived keys share a page, with a check over them all. A write of that page
 * cut short leaves a check that does not match, and then no key reads as started. Without it, a
 * cut could leave a key's byte erased, which is no state and could still be exported, or random,
 * which could read as started. (Found with formal/Record.tla.)
 */
typedef struct {
    uint8_t state[MAX_KEYS]; /* an install starts with KEY_NEW */
    uint32_t check;
} states_t;
_Static_assert(sizeof(states_t) == MAX_KEYS + 4, "the states, then their check");
_Static_assert(sizeof(states_t) <= FLASH_PAGE, "on one page");

/*
 * Written the first time the page of states is written over while it reads, so while it holds a
 * started key, before that write, and never written again, so that no cut write can reach it
 * afterwards. A page of states whose check fails then reads as keys stopped by a cut write, not as
 * a new install or a first write cut short, and the first screen says that the keys need their
 * records back. (Zealynx; formal/Record.tla checks that the screen says it exactly then.)
 */
#define STARTED_ONCE 0x4B455953 /* "KEYS" */

typedef struct {
    union {
        struct {
            uint8_t enabled;
            uint8_t genesis_root[32];
            uint8_t fee_set;
            uint8_t fee[28]; /* fee recipient 20 | gas limit 8, little endian */
        };
        uint8_t settings_page[FLASH_PAGE];
    };
    union {
        struct {
            uint8_t import_set;
            uint8_t import_sk[32]; /* the P-256 key that shares are encrypted to */
        };
        uint8_t import_page[FLASH_PAGE];
    };
    union {
        states_t states;
        uint8_t state_page[FLASH_PAGE];
    };
    union {
        uint32_t started_once; /* STARTED_ONCE once a derived key has started */
        uint8_t started_page[FLASH_PAGE];
    };
    union {
        share_t share;
        uint8_t page[FLASH_PAGE];
    } shares[MAX_SHARES];
    union {
        mark_t mark;
        uint8_t page[FLASH_PAGE];
    } marks[SLOTS][2];
} nv_t;

#define NV_PAGES (4 + MAX_SHARES + 2 * SLOTS)
_Static_assert(offsetof(nv_t, shares) == 4 * FLASH_PAGE, "settings, import key, states, started once");
_Static_assert(sizeof(((nv_t *) 0)->shares[0]) == FLASH_PAGE, "a page for each share");
_Static_assert(sizeof(((nv_t *) 0)->marks[0][0]) == FLASH_PAGE, "a page for each copy");
_Static_assert(sizeof(nv_t) == NV_PAGES * FLASH_PAGE, "nothing between the pages");

/* A derived key on this install. Keys go back to KEY_NEW only all together, when a write of their
 * page is cut short. */
#define KEY_NEW     0 /* signs nothing: the app can't tell a new key from one with a past */
#define KEY_SIGNING 1
#define KEY_STOPPED 2 /* its record was exported: signs nothing until that record comes back */

const nv_t N_nv_real __attribute__((aligned(FLASH_PAGE)));
#define N_nv (*(volatile nv_t *) PIC(&N_nv_real))

static uint8_t g_pending_root[32];
static uint8_t g_pending_data[DUTY_HEADER + DEPOSIT_SIZE];
static bool g_pending = false;

/* An aggregate or a sync committee contribution, received in several commands. */
typedef struct {
    uint8_t active;
    uint8_t kind;
    uint8_t fill;
    uint8_t header[DUTY_HEADER];
    uint8_t index_leaf[32]; /* aggregator_index */
    uint8_t inner[4][32];   /* leaves of the aggregate or of the contribution */
    uint32_t bits_len;      /* serialized length of aggregation_bits, in bytes */
    uint32_t received;
    uint32_t chunks;
    uint64_t bit_length;
    uint8_t chunk[32];
    uint8_t stack[11][32];
    uint8_t sub;         /* Gloas: the subtree being filled */
    uint8_t subs[6][32]; /* Gloas: roots of the subtrees of 1, 4, 16, 64, 256 and 1024 chunks */
} stream_t;

static stream_t g_stream;

typedef struct {
    char name[8];
    uint8_t genesis_root[32];
    uint8_t genesis_version[4];
} network_t;

/* genesis_validators_root of the networks shown by name, and their genesis fork version, under
 * which a deposit is signed. Any other network is shown in full. */
static const network_t NETWORKS[] = {
    {"Mainnet",
     {0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e,
      0x54, 0xbf, 0xe9, 0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95},
     {0x00, 0x00, 0x00, 0x00}},
    {"Hoodi",
     {0x21, 0x2f, 0x13, 0xfc, 0x4d, 0xf0, 0x78, 0xb6, 0xcb, 0x7d, 0xb2, 0x28, 0xf1, 0xc8, 0x30, 0x75,
      0x66, 0xdc, 0xec, 0xf9, 0x00, 0x86, 0x74, 0x01, 0xa9, 0x20, 0x23, 0xd7, 0xba, 0x99, 0xcb, 0x5f},
     {0x10, 0x00, 0x09, 0x10}},
    {"Sepolia",
     {0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61, 0x05, 0x2a,
      0xcf, 0x3f, 0x92, 0x09, 0xc0, 0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09, 0xed, 0x9b, 0x80, 0x78},
     {0x90, 0x00, 0x00, 0x69}},
};

/* The network of that genesis_validators_root among those shown by name, or NULL. */
static const network_t *known_network(const uint8_t *genesis_root) {
    for (size_t i = 0; i < ARRAYLEN(NETWORKS); i++) {
        if (memcmp(NETWORKS[i].genesis_root, genesis_root, 32) == 0) {
            return &NETWORKS[i];
        }
    }
    return NULL;
}

static uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) {
        v = (v << 8) | p[i];
    }
    return v;
}

/* FNV-1a. */
static uint32_t fnv1a(const void *data, size_t size) {
    const uint8_t *p = (const uint8_t *) data;
    uint32_t h = 0x811c9dc5;
    for (size_t i = 0; i < size; i++) {
        h = (h ^ p[i]) * 0x01000193;
    }
    return h;
}

static uint32_t check_of(const mark_t *m) {
    return fnv1a(m, offsetof(mark_t, check));
}

/* The states of the derived keys; all KEY_NEW, and false, when their check does not match. */
static bool read_states(states_t *s) {
    memcpy(s, (const void *) &N_nv.states, sizeof(*s));
    if (s->check != fnv1a(s->state, sizeof(s->state))) {
        memset(s->state, KEY_NEW, sizeof(s->state));
        return false;
    }
    return true;
}

/* Keys started on this install whose page of states no longer reads: they sign nothing until
 * their records come back. Until the page is written again, at the next start or import. */
bool keys_need_records(void) {
    states_t s;
    return N_nv.started_once == STARTED_ONCE && !read_states(&s);
}

static uint8_t key_state(uint32_t key) {
    states_t s;
    (void) read_states(&s);
    return s.state[key];
}

/* The whole page in one write, with its check. Before the first write over a page that reads, the
 * mark: the page holds a started key from then on. A first write that a cut spoils loses none. */
static void set_key_state(uint32_t key, uint8_t state) {
    states_t s;
    if (read_states(&s) && N_nv.started_once != STARTED_ONCE) {
        uint32_t once = STARTED_ONCE;
        nvm_write((void *) &N_nv.started_once, &once, sizeof(once));
    }
    s.state[key] = state;
    s.check = fnv1a(s.state, sizeof(s.state));
    nvm_write((void *) &N_nv.states, &s, sizeof(s));
}

/* A copy never written, as an install leaves it. */
static bool mark_is_blank(const mark_t *m) {
    const uint8_t *p = (const uint8_t *) m;
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof(*m); i++) {
        any |= p[i];
    }
    return any == 0;
}

/*
 * Latest valid record of a key. A key never used has two blank copies: seq 0 and no flags.
 *
 * False when a copy can't be read and no copy is valid. The record is then lost, and the key is
 * not taken for a new one: it would sign again what it has signed. One write cut short does not
 * give this, since the other copy is on a page of its own and stays as it was.
 */
static bool load_mark(uint32_t key, mark_t *out) {
    mark_t m;
    bool unreadable = false;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 2; i++) {
        memcpy(&m, (const void *) &N_nv.marks[key][i].mark, sizeof(m));
        if (m.seq != 0 && m.check == check_of(&m)) {
            if (m.seq > out->seq) {
                *out = m;
            }
        } else if (!mark_is_blank(&m)) {
            unreadable = true;
        }
    }
    return out->seq != 0 || !unreadable;
}

/* Written over the older copy: the latest one is on another page, and a cut write leaves it. */
static void store_mark(uint32_t key, mark_t *m) {
    m->seq += 1;
    m->check = check_of(m);
    nvm_write((void *) &N_nv.marks[key][m->seq % 2].mark, m, sizeof(*m));
}

/* Both copies blank: the record of a key never used. */
static void clear_marks(uint32_t key) {
    mark_t blank;
    memset(&blank, 0, sizeof(blank));
    for (int i = 0; i < 2; i++) {
        nvm_write((void *) &N_nv.marks[key][i].mark, &blank, sizeof(blank));
    }
}

static void hash2(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint8_t buf[64];
    memcpy(buf, a, 32);
    memcpy(buf + 32, b, 32);
    cx_hash_sha256(buf, sizeof(buf), out, 32);
}

/* hash_tree_root of a container of 5 fields, given its 5 leaves. */
static void root_of_5(uint8_t leaf[8][32], uint8_t out[32]) {
    uint8_t l[4][32];
    memset(leaf[5], 0, 96);
    for (int i = 0; i < 4; i++) {
        hash2(leaf[2 * i], leaf[2 * i + 1], l[i]);
    }
    hash2(l[0], l[1], l[0]);
    hash2(l[2], l[3], l[1]);
    hash2(l[0], l[1], out);
}

static void leaf_u64(uint8_t leaf[32], const uint8_t le[8]) {
    memset(leaf, 0, 32);
    memcpy(leaf, le, 8);
}

static void signing_root4(const uint8_t object[32],
                          const uint8_t domain_type[4],
                          const uint8_t version[4],
                          const uint8_t genesis_root[32],
                          uint8_t out[32]) {
    uint8_t v[32] = {0}, fork[32], domain[32] = {0};
    memcpy(v, version, 4);
    hash2(v, genesis_root, fork);
    memcpy(domain, domain_type, 4);
    memcpy(domain + 4, fork, 28);
    hash2(object, domain, out);
}

/* Domains of the consensus layer: one byte, then three zero bytes. */
static void signing_root(const uint8_t object[32],
                         uint8_t domain_type,
                         const uint8_t version[4],
                         const uint8_t genesis_root[32],
                         uint8_t out[32]) {
    const uint8_t type[4] = {domain_type, 0, 0, 0};
    signing_root4(object, type, version, genesis_root, out);
}

/* hash_tree_root of a BLS signature: 96 bytes, three chunks. */
static void bytes96_root(const uint8_t *sig, uint8_t out[32]) {
    uint8_t a[32], b[32], zero[32] = {0};
    hash2(sig, sig + 32, a);
    hash2(sig + 64, zero, b);
    hash2(a, b, out);
}

/* slot 8 | index 8 | block 32 | source 8+32 | target 8+32 */
static void attestation_data_root(const uint8_t *a, uint8_t out[32]) {
    uint8_t leaf[8][32], e[2][32];
    leaf_u64(leaf[0], a);
    leaf_u64(leaf[1], a + 8);
    memcpy(leaf[2], a + 16, 32);
    leaf_u64(e[0], a + 48);
    memcpy(e[1], a + 56, 32);
    hash2(e[0], e[1], leaf[3]);
    leaf_u64(e[0], a + 88);
    memcpy(e[1], a + 96, 32);
    hash2(e[0], e[1], leaf[4]);
    root_of_5(leaf, out);
}

static int sign_root(uint32_t key, const uint8_t *share, const uint8_t root[32]) {
    static const uint8_t dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    cx_ecfp_384_private_key_t sk;
    uint8_t hash[192], sig[96], raw[48];
    cx_err_t ret = cx_hash_to_field(root, 32, dst, sizeof(dst) - 1, hash, sizeof(hash));
    if (ret == CX_OK) {
        if (share != NULL) {
            memset(raw, 0, 16);
            memcpy(raw + 16, share, 32);
            ret = cx_ecfp_init_private_key_no_throw(CX_CURVE_BLS12_381_G1,
                                                    raw,
                                                    sizeof(raw),
                                                    (cx_ecfp_private_key_t *) &sk);
            explicit_bzero(raw, sizeof(raw));
        } else if (key >= MAX_KEYS) {
            memset(raw, 0, 16);
            memcpy(raw + 16, (const void *) N_nv.shares[key - MAX_KEYS].share.secret, 32);
            ret = cx_ecfp_init_private_key_no_throw(CX_CURVE_BLS12_381_G1,
                                                    raw,
                                                    sizeof(raw),
                                                    (cx_ecfp_private_key_t *) &sk);
            explicit_bzero(raw, sizeof(raw));
        } else {
            ret = get_signing_sk(key, &sk);
        }
    }
    if (ret == CX_OK) {
        ret = ox_bls12381_sign(&sk, hash, sizeof(hash), sig, sizeof(sig));
    }
    explicit_bzero(&sk, sizeof(sk));
    if (ret != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    return io_send_response_pointer(sig, sizeof(sig), SW_OK);
}

/*
 * Reads key | version | genesis root, and refuses a key or a network not enabled, and a derived
 * key that was not started on this install or whose record was exported.
 */
static int check_duty(const uint8_t *d, uint32_t *key) {
    *key = U4BE(d, 0);
    if (*key >= SLOTS || (*key >= MAX_KEYS && N_nv.shares[*key - MAX_KEYS].share.present != 1)) {
        return SW_BAD_KEY;
    }
    if (N_nv.enabled != 1 || memcmp((const void *) N_nv.genesis_root, d + 8, 32) != 0) {
        return SW_NOT_ENABLED;
    }
    if (*key < MAX_KEYS) {
        uint8_t state = key_state(*key);
        if (state != KEY_SIGNING) {
            return state == KEY_STOPPED ? SW_STOPPED : SW_NOT_STARTED;
        }
    }
    return 0;
}

int handler_sign_attestation(const uint8_t *d, const uint8_t *share) {
    uint32_t key;
    uint8_t object[32], root[32];
    mark_t m;
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *a = d + DUTY_HEADER;
    uint64_t source = le64(a + 48), target = le64(a + 88);

    if (!load_mark(key, &m)) {
        return io_send_sw(SW_UNREADABLE);
    }
    if (source > target) {
        return io_send_sw(SW_SLASHABLE);
    }
    if (m.has_attestation && (source < m.source || target <= m.target)) {
        return io_send_sw(SW_SLASHABLE);
    }
    m.has_attestation = 1;
    m.source = source;
    m.target = target;
    store_mark(key, &m);

    attestation_data_root(a, object);
    signing_root(object, 0x01, d + 4, d + 8, root);
    return sign_root(key, share, root);
}

int handler_sign_block(const uint8_t *d) {
    uint32_t key;
    uint8_t leaf[8][32], object[32], root[32];
    mark_t m;
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *h = d + DUTY_HEADER; /* slot 8 | proposer 8 | parent 32 | state 32 | body 32 */
    uint64_t slot = le64(h);

    if (!load_mark(key, &m)) {
        return io_send_sw(SW_UNREADABLE);
    }
    if (m.has_block && slot <= m.block_slot) {
        return io_send_sw(SW_SLASHABLE);
    }
    m.has_block = 1;
    m.block_slot = slot;
    store_mark(key, &m);

    leaf_u64(leaf[0], h);
    leaf_u64(leaf[1], h + 8);
    memcpy(leaf[2], h + 16, 96);
    root_of_5(leaf, object);
    signing_root(object, 0x00, d + 4, d + 8, root);
    return sign_root(key, NULL, root);
}

/* The record of a key, then one byte: the state of a derived key, or 1 for a slot with a share. */
int handler_get_mark(uint32_t key) {
    uint8_t out[offsetof(mark_t, check) + 1];
    mark_t m;
    if (key >= SLOTS) {
        return io_send_sw(SW_BAD_KEY);
    }
    if (!load_mark(key, &m)) {
        return io_send_sw(SW_UNREADABLE);
    }
    memcpy(out, &m, offsetof(mark_t, check));
    out[sizeof(out) - 1] =
        key < MAX_KEYS ? key_state(key) : N_nv.shares[key - MAX_KEYS].share.present;
    return io_send_response_pointer(out, sizeof(out), SW_OK);
}

static void screen_action(const char *first, const char *second) {
    strlcpy(g_confirm_action[0], first, sizeof(g_confirm_action[0]));
    strlcpy(g_confirm_action[1], second, sizeof(g_confirm_action[1]));
}

static void enable_choice(bool approved);

int handler_enable(const uint8_t genesis_root[32]) {
    /* The SDK already refuses a command while another one waits for the user. Kept here too,
     * so that what is stored is always what was shown. */
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    memcpy(g_pending_root, genesis_root, 32);
    screen_action("Enable", "auto signing");
    strlcpy(g_confirm_title[0], "Network", sizeof(g_confirm_title[0]));
    memcpy(g_confirm_text[0], "0x", 2);
    format_hex(g_pending_root, 32, g_confirm_text[0] + 2, sizeof(g_confirm_text[0]) - 2);
    const network_t *known = known_network(g_pending_root);
    if (known != NULL) {
        strlcpy(g_confirm_text[0], known->name, sizeof(g_confirm_text[0]));
    }
    g_pending = true;
    ui_confirm(1, enable_choice);
    return 0;
}

static void enable_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    uint8_t flag = 0;
    nvm_write((void *) &N_nv.enabled, &flag, 1);
    nvm_write((void *) N_nv.genesis_root, g_pending_root, 32);
    flag = 1;
    nvm_write((void *) &N_nv.enabled, &flag, 1);
    io_send_sw(SW_OK);
}

/* Duties that cannot be slashed: the object is small, and the device picks the domain. */
int handler_sign_small(uint8_t ins, const uint8_t *d) {
    uint32_t key;
    uint8_t object[32], root[32], a[32], b[32], domain;
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *p = d + DUTY_HEADER;
    switch (ins) {
        case SIGN_AGGREGATION_SLOT: /* slot 8 */
            leaf_u64(object, p);
            domain = 0x05;
            break;
        case SIGN_RANDAO: /* epoch 8 */
            leaf_u64(object, p);
            domain = 0x02;
            break;
        case SIGN_SYNC_MESSAGE: /* beacon_block_root 32 */
            memcpy(object, p, 32);
            domain = 0x07;
            break;
        default: /* SIGN_SYNC_SELECTION: slot 8 | subcommittee_index 8 */
            leaf_u64(a, p);
            leaf_u64(b, p + 8);
            hash2(a, b, object);
            domain = 0x08;
            break;
    }
    signing_root(object, domain, d + 4, d + 8, root);
    return sign_root(key, NULL, root);
}

/* Adds one chunk to the Merkle tree being built. Only one hash per level is kept. */
static void merkle_push(const uint8_t chunk[32]) {
    uint8_t h[32], level = 0;
    uint32_t i = g_stream.chunks;
    memcpy(h, chunk, 32);
    while (i & 1) {
        hash2(g_stream.stack[level], h, h);
        i >>= 1;
        level++;
    }
    memcpy(g_stream.stack[level], h, 32);
    g_stream.chunks++;
}

/* Root of the tree of 2^depth chunks, the missing ones being zero. */
static void merkle_finish(uint8_t depth, uint8_t out[32]) {
    uint8_t zero[32] = {0}, acc[32];
    bool have = false;
    uint32_t size = g_stream.chunks;
    for (uint8_t level = 0; level < depth; level++) {
        if (size & 1) {
            hash2(g_stream.stack[level], have ? acc : zero, acc);
            have = true;
        } else if (have) {
            hash2(acc, zero, acc);
        }
        hash2(zero, zero, zero);
        size >>= 1;
    }
    if (!have) {
        memcpy(acc, (size & 1) ? g_stream.stack[depth] : zero, 32);
    }
    memcpy(out, acc, 32);
}

/*
 * One more chunk of the bit list. Since Gloas (EIP-7688) the list is hashed as a chain of
 * subtrees of 1, 4, 16... chunks, so that its root does not depend on a maximum size.
 */
static void stream_chunk(const uint8_t chunk[32]) {
    merkle_push(chunk);
    if (g_stream.kind == STREAM_AGGREGATE_GLOAS && g_stream.chunks == (1u << (2 * g_stream.sub))) {
        merkle_finish(2 * g_stream.sub, g_stream.subs[g_stream.sub]);
        g_stream.sub++;
        g_stream.chunks = 0;
    }
}

static int stream_fail(int sw) {
    g_stream.active = 0;
    return io_send_sw(sw);
}

/*
 * First part of an AggregateAndProof or of a sync committee ContributionAndProof.
 * header | kind 1 | aggregator_index 8, then
 *   aggregate:    AttestationData 128 | length of aggregation_bits in bytes 4 | committee_bits 8
 *   contribution: slot 8 | beacon_block_root 32 | subcommittee_index 8 | aggregation_bits 16
 */
int handler_stream_begin(const uint8_t *d, size_t len) {
    uint32_t key;
    memset(&g_stream, 0, sizeof(g_stream));
    if (len < DUTY_HEADER + 1) {
        return io_send_sw(SW_WRONG_DATA_LENGTH);
    }
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    uint8_t kind = d[DUTY_HEADER];
    const uint8_t *p = d + DUTY_HEADER + 1;
    if (kind == STREAM_CONTRIBUTION) {
        if (len != DUTY_HEADER + 1 + 72) {
            return io_send_sw(SW_WRONG_DATA_LENGTH);
        }
        leaf_u64(g_stream.inner[0], p + 8);
        memcpy(g_stream.inner[1], p + 16, 32);
        leaf_u64(g_stream.inner[2], p + 48);
        memcpy(g_stream.inner[3], p + 56, 16);
    } else if (kind == STREAM_AGGREGATE || kind == STREAM_AGGREGATE_ELECTRA ||
               kind == STREAM_AGGREGATE_GLOAS) {
        if (len != DUTY_HEADER + 1 + 148) {
            return io_send_sw(SW_WRONG_DATA_LENGTH);
        }
        attestation_data_root(p + 8, g_stream.inner[1]);
        g_stream.bits_len = U4BE(p, 136);
        uint32_t limit = kind == STREAM_AGGREGATE ? LIMIT_BITS : LIMIT_BITS_ELECTRA;
        if (g_stream.bits_len == 0 || g_stream.bits_len > limit / 8 + 1) {
            return io_send_sw(SW_BAD_DUTY);
        }
        if (kind != STREAM_AGGREGATE) {
            memcpy(g_stream.inner[3], p + 140, 8);
        }
    } else {
        return io_send_sw(SW_BAD_DUTY);
    }
    leaf_u64(g_stream.index_leaf, p);
    memcpy(g_stream.header, d, DUTY_HEADER);
    g_stream.kind = kind;
    g_stream.active = 1;
    return io_send_sw(SW_OK);
}

/* The bytes of aggregation_bits, in order. The last one holds the bit that ends the list. */
int handler_stream_bits(const uint8_t *d, size_t len) {
    if (!g_stream.active || g_stream.kind == STREAM_CONTRIBUTION || len == 0 ||
        g_stream.received + len > g_stream.bits_len) {
        return stream_fail(SW_BAD_DUTY);
    }
    uint32_t limit = g_stream.kind == STREAM_AGGREGATE ? LIMIT_BITS : LIMIT_BITS_ELECTRA;
    for (size_t i = 0; i < len; i++) {
        uint8_t byte = d[i];
        g_stream.received++;
        if (g_stream.received == g_stream.bits_len) {
            uint8_t top = 7;
            if (byte == 0) {
                return stream_fail(SW_BAD_DUTY);
            }
            while ((byte >> top) == 0) {
                top--;
            }
            g_stream.bit_length = 8 * (uint64_t) (g_stream.bits_len - 1) + top;
            if (g_stream.bit_length > limit) {
                return stream_fail(SW_BAD_DUTY);
            }
            if (top == 0) {
                break; /* the last byte only ends the list */
            }
            byte &= (uint8_t) ~(1u << top);
        }
        g_stream.chunk[g_stream.fill++] = byte;
        if (g_stream.fill == 32) {
            stream_chunk(g_stream.chunk);
            memset(g_stream.chunk, 0, 32);
            g_stream.fill = 0;
        }
    }
    return io_send_sw(SW_OK);
}

/* Last part: the aggregate signature 96 | selection_proof 96. Signs. */
int handler_stream_end(const uint8_t *d) {
    uint32_t key;
    uint8_t object[32], root[32], inner[32], a[32], b[32], zero[32] = {0}, domain;
    if (!g_stream.active) {
        return io_send_sw(SW_BAD_DUTY);
    }
    g_stream.active = 0;
    int sw = check_duty(g_stream.header, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    if (g_stream.kind == STREAM_CONTRIBUTION) {
        uint8_t leaf[8][32];
        memcpy(leaf, g_stream.inner, sizeof(g_stream.inner));
        bytes96_root(d, leaf[4]);
        root_of_5(leaf, inner);
        domain = 0x09;
    } else {
        if (g_stream.received != g_stream.bits_len) {
            return io_send_sw(SW_BAD_DUTY);
        }
        if (g_stream.fill != 0) {
            stream_chunk(g_stream.chunk);
        }
        if (g_stream.kind == STREAM_AGGREGATE_GLOAS) {
            uint8_t count = g_stream.sub;
            if (g_stream.chunks != 0) {
                merkle_finish(2 * g_stream.sub, g_stream.subs[g_stream.sub]);
                count++;
            }
            memset(a, 0, 32);
            while (count > 0) {
                count--;
                hash2(g_stream.subs[count], a, a);
            }
        } else {
            merkle_finish(g_stream.kind == STREAM_AGGREGATE ? 3 : 9, a);
        }
        memset(b, 0, 32);
        for (int i = 0; i < 8; i++) {
            b[i] = (uint8_t) (g_stream.bit_length >> (8 * i));
        }
        hash2(a, b, g_stream.inner[0]); /* the length is mixed in */
        bytes96_root(d, g_stream.inner[2]);
        if (g_stream.kind == STREAM_AGGREGATE_GLOAS) {
            /* A progressive container of four fields: the first alone, then the next three. */
            hash2(g_stream.inner[1], g_stream.inner[2], a);
            hash2(g_stream.inner[3], zero, b);
            hash2(a, b, a);
            hash2(a, zero, a);
            hash2(g_stream.inner[0], a, a);
            memset(b, 0, 32);
            b[0] = 0x0f; /* its four fields are active */
            hash2(a, b, inner);
        } else {
            hash2(g_stream.inner[0], g_stream.inner[1], a);
            hash2(g_stream.inner[2], g_stream.inner[3], b);
            hash2(a, b, inner);
        }
        domain = 0x06;
    }
    hash2(g_stream.index_leaf, inner, a);
    bytes96_root(d + 96, b);
    hash2(b, zero, b);
    hash2(a, b, object);
    signing_root(object, domain, g_stream.header + 4, g_stream.header + 8, root);
    return sign_root(key, NULL, root);
}

static void exit_choice(bool approved) {
    uint8_t object[32], root[32], a[32], b[32];
    const uint8_t *d = g_pending_data;
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    leaf_u64(a, d + DUTY_HEADER);
    leaf_u64(b, d + DUTY_HEADER + 8);
    hash2(a, b, object);
    signing_root(object, 0x04, d + 4, d + 8, root);
    sign_root(U4BE(d, 0), NULL, root);
}

/* header | epoch 8 | validator_index 8. Asked on the device every time. */
int handler_sign_exit(const uint8_t *d) {
    uint32_t key;
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    memcpy(g_pending_data, d, DUTY_HEADER + 16);
    screen_action("Exit", "validator");
    strlcpy(g_confirm_title[0], "Validator", sizeof(g_confirm_title[0]));
    format_u64(g_confirm_text[0], sizeof(g_confirm_text[0]), le64(d + DUTY_HEADER + 8));
    strlcpy(g_confirm_title[1], "Epoch", sizeof(g_confirm_title[1]));
    format_u64(g_confirm_text[1], sizeof(g_confirm_text[1]), le64(d + DUTY_HEADER));
    g_pending = true;
    ui_confirm(2, exit_choice);
    return 0;
}

static void fee_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    uint8_t flag = 0;
    nvm_write((void *) &N_nv.fee_set, &flag, 1);
    nvm_write((void *) N_nv.fee, g_pending_data, 28);
    flag = 1;
    nvm_write((void *) &N_nv.fee_set, &flag, 1);
    io_send_sw(SW_OK);
}

/* fee recipient 20 | gas limit 8. The only registrations signed afterwards are for these. */
int handler_set_fee(const uint8_t *d) {
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    memcpy(g_pending_data, d, 28);
    screen_action("Set fee", "recipient");
    strlcpy(g_confirm_title[0], "Recipient", sizeof(g_confirm_title[0]));
    memcpy(g_confirm_text[0], "0x", 2);
    format_hex(g_pending_data, 20, g_confirm_text[0] + 2, sizeof(g_confirm_text[0]) - 2);
    strlcpy(g_confirm_title[1], "Gas limit", sizeof(g_confirm_title[1]));
    format_u64(g_confirm_text[1], sizeof(g_confirm_text[1]), le64(g_pending_data + 20));
    g_pending = true;
    ui_confirm(2, fee_choice);
    return 0;
}

/* The validator's public key: derived here, or the one a share was imported for. */
static cx_err_t signing_pk(uint32_t key, uint8_t pk[48]) {
    if (key >= MAX_KEYS) {
        memcpy(pk, (const void *) N_nv.shares[key - MAX_KEYS].share.group_pk, 48);
        return CX_OK;
    }
    return derive_signing_pk(key, pk);
}

/*
 * Builder registration: header | fee recipient 20 | gas limit 8 | timestamp 8.
 * The public key in the message is the device's own. The version in the header is the genesis
 * fork version, and the domain uses a zero genesis_validators_root, as the builder API says.
 */
int handler_sign_registration(const uint8_t *d) {
    static const uint8_t builder[4] = {0, 0, 0, 1};
    uint32_t key;
    uint8_t leaf[4][32], object[32], root[32], pk[48], zero[32] = {0};
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *r = d + DUTY_HEADER;
    if (N_nv.fee_set != 1 || memcmp((const void *) N_nv.fee, r, 28) != 0) {
        return io_send_sw(SW_SETTING);
    }
    if (signing_pk(key, pk) != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    memset(leaf, 0, sizeof(leaf));
    memcpy(leaf[0], r, 20);
    memcpy(leaf[1], r + 20, 8);
    memcpy(leaf[2], r + 28, 8);
    memcpy(leaf[3], pk + 32, 16);
    hash2(pk, leaf[3], leaf[3]);
    hash2(leaf[0], leaf[1], leaf[0]);
    hash2(leaf[2], leaf[3], leaf[1]);
    hash2(leaf[0], leaf[1], object);
    signing_root4(object, builder, d + 4, zero, root);
    return sign_root(key, NULL, root);
}

/* An amount in Gwei, written in ether: "32 ETH", "1.5 ETH". */
static void format_ether(char *out, size_t size, uint64_t gwei) {
    char fraction[10];
    format_u64(out, size, gwei / 1000000000);
    uint64_t rest = gwei % 1000000000;
    if (rest != 0) {
        for (int i = 8; i >= 0; i--) {
            fraction[i] = (char) ('0' + rest % 10);
            rest /= 10;
        }
        int end = 9;
        while (fraction[end - 1] == '0') {
            end--;
        }
        fraction[end] = '\0';
        strlcat(out, ".", size);
        strlcat(out, fraction, size);
    }
    strlcat(out, " ETH", size);
}

/* The signing root of a DepositMessage: the public key (two chunks), the withdrawal credentials
 * and the amount, under the genesis fork version and a zero genesis_validators_root. */
static void deposit_root(const uint8_t pk[48],
                         const uint8_t credentials[32],
                         const uint8_t amount[8],
                         const uint8_t version[4],
                         uint8_t root[32]) {
    uint8_t leaf[4][32], object[32], zero[32] = {0};
    memset(leaf, 0, sizeof(leaf));
    memcpy(leaf[0], pk, 32);
    memcpy(leaf[1], pk + 32, 16);
    hash2(leaf[0], leaf[1], leaf[0]);
    memcpy(leaf[1], credentials, 32);
    leaf_u64(leaf[2], amount);
    hash2(leaf[0], leaf[1], leaf[0]);
    hash2(leaf[2], leaf[3], leaf[1]);
    hash2(leaf[0], leaf[1], object);
    signing_root(object, 0x03, version, zero, root);
}

static void deposit_choice(bool approved) {
    uint8_t root[32], pk[48];
    const uint8_t *d = g_pending_data;
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    uint32_t key = U4BE(d, 0);
    if (signing_pk(key, pk) != CX_OK) {
        io_send_sw(SW_BAD_STATE);
        return;
    }
    deposit_root(pk, d + DUTY_HEADER, d + DUTY_HEADER + 32, d + 4, root);
    sign_root(key, NULL, root);
}

/*
 * A deposit: header | withdrawal_credentials 32 | amount 8, in Gwei. The public key in the
 * message is the device's own. The version in the header is the network's genesis fork version,
 * and the domain uses a zero genesis_validators_root: a deposit is valid on its network whatever
 * the fork. Asked on the device every time: the first deposit for a key sets the credentials,
 * which decide who can withdraw the validator's balance. Credentials of a kind that has no
 * withdrawal (a prefix above 0x02), or an address not preceded by 11 zero bytes, are refused.
 */
int handler_sign_deposit(const uint8_t *d) {
    uint32_t key;
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    const uint8_t *c = d + DUTY_HEADER;
    static const uint8_t zeros[11] = {0};
    if (c[0] > 0x02 || (c[0] != 0x00 && memcmp(c + 1, zeros, sizeof(zeros)) != 0)) {
        return io_send_sw(SW_BAD_DUTY);
    }
    const network_t *known = known_network((const uint8_t *) N_nv.genesis_root);
    if (known != NULL && memcmp(known->genesis_version, d + 4, 4) != 0) {
        return io_send_sw(SW_BAD_DUTY);
    }
    memcpy(g_pending_data, d, DUTY_HEADER + DEPOSIT_SIZE);
    screen_action("Deposit", "validator");
    strlcpy(g_confirm_title[0], "Amount", sizeof(g_confirm_title[0]));
    format_ether(g_confirm_text[0], sizeof(g_confirm_text[0]), le64(c + 32));
    strlcpy(g_confirm_title[1], "Withdrawal", sizeof(g_confirm_title[1]));
    memcpy(g_confirm_text[1], "0x", 2);
    format_hex(c, 32, g_confirm_text[1] + 2, sizeof(g_confirm_text[1]) - 2);
    strlcpy(g_confirm_title[2], "Network", sizeof(g_confirm_title[2]));
    if (known != NULL) {
        strlcpy(g_confirm_text[2], known->name, sizeof(g_confirm_text[2]));
    } else {
        /* Another network was shown in full when it was enabled; a deposit depends only on its
         * genesis fork version. */
        strlcpy(g_confirm_text[2], "genesis fork 0x", sizeof(g_confirm_text[2]));
        format_hex(d + 4, 4, g_confirm_text[2] + 15, sizeof(g_confirm_text[2]) - 15);
    }
    g_pending = true;
    ui_confirm(3, deposit_choice);
    return 0;
}

#ifdef TEST_BUILD
/*
 * The API's example and the consensus-specs vectors are deposits of other keys, under credentials
 * of any kind: the test build hashes the public key it is given and asks nothing.
 * header | pubkey 48 | withdrawal_credentials 32 | amount 8
 */
int handler_test_sign_deposit(const uint8_t *d) {
    uint32_t key;
    uint8_t root[32];
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    deposit_root(d + DUTY_HEADER, d + DUTY_HEADER + 48, d + DUTY_HEADER + 80, d + 4, root);
    return sign_root(key, NULL, root);
}
#endif

/*
 * Gloas: a vote of the payload timeliness committee, PayloadAttestationData. Nothing in it can be
 * slashed. header | beacon_block_root 32 | slot 8 | payload_present 1 | blob_data_available 1, and a
 * boolean is 0 or 1.
 */
int handler_sign_payload_attestation(const uint8_t *d) {
    uint32_t key;
    uint8_t leaf[4][32], object[32], root[32];
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *p = d + DUTY_HEADER;
    if (p[40] > 1 || p[41] > 1) {
        return io_send_sw(SW_BAD_DUTY);
    }
    memcpy(leaf[0], p, 32);
    leaf_u64(leaf[1], p + 32);
    memset(leaf[2], 0, 64);
    leaf[2][0] = p[40];
    leaf[3][0] = p[41];
    hash2(leaf[0], leaf[1], leaf[0]);
    hash2(leaf[2], leaf[3], leaf[1]);
    hash2(leaf[0], leaf[1], object);
    signing_root(object, 0x0C, d + 4, d + 8, root);
    return sign_root(key, NULL, root);
}

/*
 * Gloas: the envelope of an execution payload that the validator built itself. The payload and the
 * execution requests come as their roots, computed by the host as a block's body is; the envelope
 * is hashed here, a progressive container of five fields (EIP-7495, EIP-7916). A validator's key
 * signs no other builder's envelope: builder_index must be BUILDER_INDEX_SELF_BUILD.
 * header | payload 32 | execution requests 32 | builder_index 8 | beacon_block_root 32 |
 * parent_beacon_block_root 32
 */
static int sign_envelope(const uint8_t *d, bool any_builder) {
    static const uint8_t self_build[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint32_t key;
    uint8_t a[32], b[32], object[32], root[32], zero[32] = {0}, fields[32] = {0x1f};
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *e = d + DUTY_HEADER;
    if (!any_builder && memcmp(e + 64, self_build, 8) != 0) {
        return io_send_sw(SW_BAD_DUTY);
    }
    /* The spine: the first field alone, then a subtree of the next four, closed by a zero node. */
    leaf_u64(b, e + 64);
    hash2(e + 32, b, a);
    hash2(e + 72, e + 104, b);
    hash2(a, b, a);
    hash2(a, zero, a);
    hash2(e, a, a);
    /* The five fields are all active: 0b11111. */
    hash2(a, fields, object);
    signing_root(object, 0x0B, d + 4, d + 8, root);
    return sign_root(key, NULL, root);
}

int handler_sign_envelope(const uint8_t *d) {
    return sign_envelope(d, false);
}

#ifdef TEST_BUILD
/* The consensus-specs vectors are envelopes of many builders: the test build hashes them all. */
int handler_test_sign_envelope(const uint8_t *d) {
    return sign_envelope(d, true);
}
#endif

/*
 * Gloas: the proposer's preferences for a slot, which builders read. Signed only for the fee
 * recipient and gas limit approved on the device, as a builder registration is.
 * header | dependent_root 32 | proposal_slot 8 | validator_index 8 | fee recipient 20 | gas limit 8
 */
int handler_sign_preferences(const uint8_t *d) {
    uint32_t key;
    uint8_t leaf[8][32], object[32], root[32];
    int sw = check_duty(d, &key);
    if (sw != 0) {
        return io_send_sw(sw);
    }
    const uint8_t *p = d + DUTY_HEADER;
    if (N_nv.fee_set != 1 || memcmp((const void *) N_nv.fee, p + 48, 28) != 0) {
        return io_send_sw(SW_SETTING);
    }
    memcpy(leaf[0], p, 32);
    leaf_u64(leaf[1], p + 32);
    leaf_u64(leaf[2], p + 40);
    memset(leaf[3], 0, 32);
    memcpy(leaf[3], p + 48, 20);
    leaf_u64(leaf[4], p + 68);
    root_of_5(leaf, object);
    signing_root(object, 0x0D, d + 4, d + 8, root);
    return sign_root(key, NULL, root);
}

/* The public key of a key, and for a slot the number of the share it holds. */
int handler_get_pk(uint32_t key) {
    uint8_t out[49];
    if (key < MAX_KEYS) {
        return handler_get_signing_pk(key);
    }
    if (key >= SLOTS || N_nv.shares[key - MAX_KEYS].share.present != 1) {
        return io_send_sw(SW_BAD_KEY);
    }
    memcpy(out, (const void *) N_nv.shares[key - MAX_KEYS].share.group_pk, 48);
    out[48] = N_nv.shares[key - MAX_KEYS].share.index;
    return io_send_response_pointer(out, sizeof(out), SW_OK);
}

/* The P-256 key that shares are encrypted to. It is made here at first use and never leaves. */
static cx_err_t import_key(cx_ecfp_256_private_key_t *priv, cx_ecfp_256_public_key_t *pub) {
    uint8_t raw[32];
    cx_err_t ret;
    if (N_nv.import_set != 1) {
        uint8_t flag = 1;
        ret = cx_ecfp_generate_pair_no_throw(CX_CURVE_SECP256R1,
                                             (cx_ecfp_public_key_t *) pub,
                                             (cx_ecfp_private_key_t *) priv,
                                             0);
        if (ret == CX_OK) {
            nvm_write((void *) N_nv.import_sk, priv->d, 32);
            nvm_write((void *) &N_nv.import_set, &flag, 1);
        }
        return ret;
    }
    memcpy(raw, (const void *) N_nv.import_sk, 32);
    ret = cx_ecfp_init_private_key_no_throw(CX_CURVE_SECP256R1,
                                            raw,
                                            sizeof(raw),
                                            (cx_ecfp_private_key_t *) priv);
    explicit_bzero(raw, sizeof(raw));
    if (ret == CX_OK) {
        ret = cx_ecfp_generate_pair_no_throw(CX_CURVE_SECP256R1,
                                             (cx_ecfp_public_key_t *) pub,
                                             (cx_ecfp_private_key_t *) priv,
                                             1);
    }
    return ret;
}

static uint8_t g_import_pub[65];

static void import_key_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    io_send_response_pointer(g_import_pub, sizeof(g_import_pub), SW_OK);
}

/*
 * Gives the key to encrypt a share to. The screen shows a check of it, to compare with the one
 * shown where the share is encrypted: a host in between cannot put its own key in its place.
 */
int handler_get_import_key(void) {
    cx_ecfp_256_private_key_t priv;
    cx_ecfp_256_public_key_t pub;
    uint8_t digest[32];
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    cx_err_t ret = import_key(&priv, &pub);
    explicit_bzero(&priv, sizeof(priv));
    if (ret != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    memcpy(g_import_pub, pub.W, sizeof(g_import_pub));
    cx_hash_sha256(g_import_pub, sizeof(g_import_pub), digest, sizeof(digest));
    screen_action("Show", "import key");
    strlcpy(g_confirm_title[0], "Key check", sizeof(g_confirm_title[0]));
    format_hex(digest, 8, g_confirm_text[0], sizeof(g_confirm_text[0]));
    g_pending = true;
    ui_confirm(1, import_key_choice);
    return 0;
}

static struct {
    uint8_t header[IMPORT_HEADER];
    uint8_t secret[32];
} g_import;

/* The order of the group: a share is a number below it, and not zero. */
static const uint8_t BLS_ORDER[32] = {0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8,
                                      0x08, 0x09, 0xa1, 0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe,
                                      0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01};

static void import_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (approved) {
        const uint8_t *h = g_import.header;
        uint8_t slot = h[0], flag = 0;
        share_t s;
        mark_t m;
        /* The slot is empty while it is rewritten. Its record starts where the import says. */
        nvm_write((void *) &N_nv.shares[slot].share.present, &flag, 1);
        clear_marks(MAX_KEYS + slot);
        memset(&m, 0, sizeof(m));
        m.has_attestation = h[74] & 1;
        m.has_block = (h[74] >> 1) & 1;
        m.source = le64(h + 50);
        m.target = le64(h + 58);
        m.block_slot = le64(h + 66);
        store_mark(MAX_KEYS + slot, &m);
        memset(&s, 0, sizeof(s));
        s.index = h[1];
        memcpy(s.secret, g_import.secret, sizeof(s.secret));
        memcpy(s.group_pk, h + 2, sizeof(s.group_pk));
        nvm_write((void *) &N_nv.shares[slot].share, &s, sizeof(s));
        explicit_bzero(&s, sizeof(s));
        flag = 1;
        nvm_write((void *) &N_nv.shares[slot].share.present, &flag, 1);
    }
    explicit_bzero(&g_import, sizeof(g_import));
    io_send_sw(approved ? SW_OK : ui_refusal());
}

/*
 * A share of a validator key, encrypted to the device: ECDH on P-256 with a key of the sender made
 * for this message, HKDF-SHA256, AES-256-GCM. Everything in clear before the sender's key is
 * authenticated with the share: the slot, the share's number, the validator's public key, and
 * what the validator signed before (the record starts there, as in an EIP-3076 import).
 */
int handler_import_share(const uint8_t *d) {
    static const char label[] = "ledger-validator-signer share import v1";
    cx_ecfp_256_private_key_t priv;
    cx_ecfp_256_public_key_t pub;
    cx_aes_gcm_context_t gcm;
    uint8_t z[32], prk[32], k[32], zero[32] = {0};
    uint8_t info[sizeof(label) - 1 + 65 + 65 + 1];
    const uint8_t *sender = d + IMPORT_HEADER, *nonce = sender + 65, *ct = nonce + 12, *tag = ct + 32;
    uint64_t source = le64(d + 50), target = le64(d + 58), block_slot = le64(d + 66);
    const uint64_t limit = 1000000000000ULL; /* keeps the numbers readable on the screen */
    int diff = 0;

    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    if (d[0] >= MAX_SHARES || d[1] == 0 || (d[74] & ~3) != 0 || N_nv.import_set != 1 ||
        source >= limit || target >= limit || block_slot >= limit) {
        return io_send_sw(SW_BAD_IMPORT);
    }
    /* A starting point comes with its flags: without them it would be stored and never read. */
    if (((d[74] & 1) == 0 && (source != 0 || target != 0)) || ((d[74] & 2) == 0 && block_slot != 0)) {
        return io_send_sw(SW_BAD_IMPORT);
    }
    /* One share of a key per device. Another share of a key held in another slot would let this
     * device give two partial signatures, enough to sign alone; the same share would get a second
     * record. A device that takes a new share of its key takes it in the slot of the old one. */
    for (uint8_t i = 0; i < MAX_SHARES; i++) {
        if (i != d[0] && N_nv.shares[i].share.present == 1 &&
            memcmp((const void *) N_nv.shares[i].share.group_pk, d + 2, 48) == 0) {
            return io_send_sw(SW_BAD_IMPORT);
        }
    }
    cx_err_t ret = import_key(&priv, &pub);
    if (ret == CX_OK) {
        ret = cx_ecdh_no_throw((cx_ecfp_private_key_t *) &priv, CX_ECDH_X, sender, 65, z, sizeof(z));
    }
    explicit_bzero(&priv, sizeof(priv));
    if (ret == CX_OK) {
        /* HKDF-SHA256 with an empty salt. The two public keys are part of the context. */
        cx_hmac_sha256(zero, sizeof(zero), z, sizeof(z), prk, sizeof(prk));
        memcpy(info, label, sizeof(label) - 1);
        memcpy(info + sizeof(label) - 1, sender, 65);
        memcpy(info + sizeof(label) - 1 + 65, pub.W, 65);
        info[sizeof(info) - 1] = 1;
        cx_hmac_sha256(prk, sizeof(prk), info, sizeof(info), k, sizeof(k));
        cx_aes_gcm_init(&gcm);
        ret = cx_aes_gcm_set_key(&gcm, k, sizeof(k));
    }
    if (ret == CX_OK) {
        ret = cx_aes_gcm_decrypt_and_auth(&gcm,
                                          (uint8_t *) ct,
                                          32,
                                          nonce,
                                          12,
                                          d,
                                          IMPORT_HEADER,
                                          g_import.secret,
                                          tag,
                                          16);
    }
    explicit_bzero(z, sizeof(z));
    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(k, sizeof(k));
    explicit_bzero(&gcm, sizeof(gcm));
    if (ret == CX_OK) {
        ret = cx_math_cmp_no_throw(g_import.secret, BLS_ORDER, 32, &diff);
    }
    if (ret != CX_OK || diff >= 0 || cx_math_is_zero(g_import.secret, 32)) {
        explicit_bzero(&g_import, sizeof(g_import));
        return io_send_sw(SW_BAD_IMPORT);
    }
    memcpy(g_import.header, d, IMPORT_HEADER);

    /* The same key in the same slot keeps the higher of the two records. */
    if (N_nv.shares[d[0]].share.present == 1 &&
        memcmp((const void *) N_nv.shares[d[0]].share.group_pk, d + 2, 48) == 0) {
        mark_t old;
        /* A record that can't be read has nothing to keep: the slot then starts where the import
         * says, as on a new device, and the screen shows that point. */
        (void) load_mark(MAX_KEYS + d[0], &old);
        if (old.has_attestation) {
            source = old.source > source || !(d[74] & 1) ? old.source : source;
            target = old.target > target || !(d[74] & 1) ? old.target : target;
            g_import.header[74] |= 1;
        }
        if (old.has_block) {
            block_slot = old.block_slot > block_slot || !(d[74] & 2) ? old.block_slot : block_slot;
            g_import.header[74] |= 2;
        }
        for (int i = 0; i < 8; i++) {
            g_import.header[50 + i] = (uint8_t) (source >> (8 * i));
            g_import.header[58 + i] = (uint8_t) (target >> (8 * i));
            g_import.header[66 + i] = (uint8_t) (block_slot >> (8 * i));
        }
    }

    char *t = g_confirm_text[0];
    size_t size = sizeof(g_confirm_text[0]);
    screen_action("Import", "key share");
    strlcpy(g_confirm_title[0], "Slot", sizeof(g_confirm_title[0]));
    format_u64(t, size, d[0]);
    strlcat(t, ", share ", size);
    format_u64(t + strlen(t), size - strlen(t), d[1]);

    t = g_confirm_text[1];
    strlcpy(g_confirm_title[1], "Group key", sizeof(g_confirm_title[1]));
    memcpy(t, "0x", 2);
    format_hex(d + 2, 6, t + 2, size - 2);
    strlcat(t, "..", size);
    format_hex(d + 2 + 42, 6, t + strlen(t), size - strlen(t));

    t = g_confirm_text[2];
    strlcpy(g_confirm_title[2], "Not before", sizeof(g_confirm_title[2]));
    if (g_import.header[74] == 0) {
        strlcpy(t, "nothing signed yet", size);
    } else {
        strlcpy(t, "source ", size);
        format_u64(t + strlen(t), size - strlen(t), source);
        strlcat(t, ", target ", size);
        format_u64(t + strlen(t), size - strlen(t), target);
        strlcat(t, ", slot ", size);
        format_u64(t + strlen(t), size - strlen(t), block_slot);
    }
    g_pending = true;
    ui_confirm(3, import_choice);
    return 0;
}

/*
 * A key derived on the device, across an update. A new version of the app, or an update of the
 * OS, starts from an empty memory: the record is gone, and the key is the same. So:
 * - an install signs nothing with a derived key until a person starts it as new, or its record
 *   is imported;
 * - the export of a record stops the key before the record leaves, as EIP-3076 asks (export only
 *   once the signer has stopped): the copy the host holds is then the last word of this install;
 * - an export carries a tag keyed from the seed, and the app takes back only its own.
 * What the app can't see: after an update, an export older than the last one. Its screen shows
 * the record it brings, to compare with what the export screen showed. (Design: Zealynx.)
 */
static struct {
    uint32_t key;
    mark_t mark;               /* the record shown: the one exported, or the one a key starts at */
    bool floor;                /* start: the record shown is stored, since a floor raised it */
    uint8_t blob[RECORD_SIZE]; /* export: what leaves once the key is stopped */
} g_record;

/*
 * At the press: is the key's record still the one the screen was made from? The SDK refuses
 * commands while the device waits for a press, so nothing can have been signed meanwhile. Checked
 * here too, so that what leaves or what is stored is always what was shown.
 */
static bool record_unchanged(void) {
    mark_t now;
    /* A record that can't be read has seq 0, here as when the screen was made. */
    (void) load_mark(g_record.key, &now);
    return now.seq == g_record.mark.seq;
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t) (v >> (8 * i));
    }
}

/* HMAC-SHA256 over a label and the fields of an export, with the key's own tagging key. */
static cx_err_t record_tag(uint32_t key, const uint8_t *body, uint8_t tag[32]) {
    static const char label[] = "ledger-validator-signer record export v1";
    uint8_t k[32], msg[sizeof(label) - 1 + RECORD_BODY];
    cx_err_t ret = get_record_key(key, k);
    if (ret == CX_OK) {
        memcpy(msg, label, sizeof(label) - 1);
        memcpy(msg + sizeof(label) - 1, body, RECORD_BODY);
        cx_hmac_sha256(k, sizeof(k), msg, sizeof(msg), tag, 32);
    }
    explicit_bzero(k, sizeof(k));
    return ret;
}

/* The three fields of the screen: the key, its votes and its blocks. */
static void show_record(uint32_t key, const mark_t *m) {
    char *t = g_confirm_text[1];
    size_t size = sizeof(g_confirm_text[1]);
    strlcpy(g_confirm_title[0], "Key", sizeof(g_confirm_title[0]));
    format_u64(g_confirm_text[0], sizeof(g_confirm_text[0]), key);
    strlcpy(g_confirm_title[1], "Votes", sizeof(g_confirm_title[1]));
    if (m->has_attestation) {
        strlcpy(t, "source ", size);
        format_u64(t + strlen(t), size - strlen(t), m->source);
        strlcat(t, ", target ", size);
        format_u64(t + strlen(t), size - strlen(t), m->target);
    } else {
        strlcpy(t, "none signed", size);
    }
    t = g_confirm_text[2];
    strlcpy(g_confirm_title[2], "Blocks", sizeof(g_confirm_title[2]));
    if (m->has_block) {
        strlcpy(t, "slot ", size);
        format_u64(t + strlen(t), size - strlen(t), m->block_slot);
    } else {
        strlcpy(t, "none signed", size);
    }
}

static void start_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    if (!record_unchanged()) {
        io_send_sw(SW_BUSY);
        return;
    }
    /* The record first: a write cut between the two leaves a key that does not sign. */
    if (g_record.floor) {
        store_mark(g_record.key, &g_record.mark);
    }
    set_key_state(g_record.key, KEY_SIGNING);
    io_send_sw(SW_OK);
}

/*
 * A person starts a key on this install. With the key number alone, they say that the key is new:
 * it signs from the record of this install, an empty one after an install, or the one it kept when
 * a write of the page of states cut short stopped it. With a floor, they say what the key
 * signed last, as they noted it at the export or as a beacon explorer shows it for the validator:
 * the key then starts from that record, and refuses what it would refuse had it signed those
 * itself. A floor needs no tag, since it can only raise the record: the worst a wrong one does is
 * to keep the key from signing until the chain is past it. (Floor: Zealynx.) It names its network,
 * which has to be the one enabled: what a key signed on another network says nothing of this one.
 *
 * d: key 4 [| flags 1 | source 8 | target 8 | block slot 8 | genesis_validators_root 32], the
 * flags as in an export.
 */
int handler_start_key(const uint8_t *d, size_t len) {
    uint32_t key = U4BE(d, 0);
    mark_t m;
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    if (key >= MAX_KEYS || key_state(key) == KEY_SIGNING) {
        return io_send_sw(SW_BAD_KEY);
    }
    /* A stopped key comes back with its record, shown on the screen, and no other way. */
    if (key_state(key) == KEY_STOPPED) {
        return io_send_sw(SW_STOPPED);
    }
    if (!load_mark(key, &m)) {
        return io_send_sw(SW_UNREADABLE);
    }
    g_record.floor = len > 4;
    if (g_record.floor) {
        const uint8_t *f = d + 4;
        if (N_nv.enabled != 1 || memcmp((const void *) N_nv.genesis_root, f + 25, 32) != 0) {
            return io_send_sw(SW_NOT_ENABLED);
        }
        uint64_t source = le64(f + 1), target = le64(f + 9), block_slot = le64(f + 17);
        const uint64_t limit = 1000000000000ULL; /* keeps the numbers readable on the screen */
        /* A floor holds a vote, a block or both, each with its flag, and no vote has its source
         * above its target. */
        if (f[0] == 0 || (f[0] & ~3) != 0 || source >= limit || target >= limit || block_slot >= limit ||
            source > target || ((f[0] & 1) == 0 && target != 0) || ((f[0] & 2) == 0 && block_slot != 0)) {
            return io_send_sw(SW_BAD_IMPORT);
        }
        /* Never below what this install holds. */
        if (f[0] & 1) {
            m.source = (m.has_attestation && m.source > source) ? m.source : source;
            m.target = (m.has_attestation && m.target > target) ? m.target : target;
            m.has_attestation = 1;
        }
        if (f[0] & 2) {
            m.block_slot = (m.has_block && m.block_slot > block_slot) ? m.block_slot : block_slot;
            m.has_block = 1;
        }
    }
    g_record.key = key;
    g_record.mark = m;
    screen_action("Start key", g_record.floor ? "from a floor" : "as new");
    show_record(key, &m);
    g_pending = true;
    ui_confirm(3, start_choice);
    return 0;
}

static void export_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    if (!record_unchanged()) {
        io_send_sw(SW_BUSY);
        return;
    }
    /* The key stops before its record leaves, and the answer waits for the write. */
    set_key_state(g_record.key, KEY_STOPPED);
    if (key_state(g_record.key) != KEY_STOPPED) {
        io_send_sw(SW_BAD_STATE);
        return;
    }
    io_send_response_pointer(g_record.blob, RECORD_SIZE, SW_OK);
}

/* The record of a derived key, for the network that is enabled. Asked again while the key is
 * stopped, it gives the same export: nothing was signed in between. */
int handler_export_record(uint32_t key) {
    mark_t m;
    uint8_t *b = g_record.blob;
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    if (key >= MAX_KEYS) {
        return io_send_sw(SW_BAD_KEY);
    }
    if (N_nv.enabled != 1) {
        return io_send_sw(SW_NOT_ENABLED);
    }
    /* Only a key started on this install, or stopped by its export, gives its record. */
    uint8_t state = key_state(key);
    if (state != KEY_SIGNING && state != KEY_STOPPED) {
        return io_send_sw(SW_NOT_STARTED);
    }
    if (!load_mark(key, &m)) {
        return io_send_sw(SW_UNREADABLE);
    }
    for (int i = 0; i < 4; i++) {
        b[i] = (uint8_t) (key >> (8 * (3 - i)));
    }
    if (signing_pk(key, b + 4) != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    memcpy(b + 52, (const void *) N_nv.genesis_root, 32);
    b[84] = (uint8_t) ((m.has_attestation ? 1 : 0) | (m.has_block ? 2 : 0));
    put_le64(b + 85, m.source);
    put_le64(b + 93, m.target);
    put_le64(b + 101, m.block_slot);
    if (record_tag(key, b, b + RECORD_BODY) != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    g_record.key = key;
    g_record.mark = m;
    screen_action("Export record", "and stop key");
    show_record(key, &m);
    g_pending = true;
    ui_confirm(3, export_choice);
    return 0;
}

static void record_choice(bool approved) {
    if (!g_pending) {
        return;
    }
    g_pending = false;
    if (!approved) {
        io_send_sw(ui_refusal());
        return;
    }
    if (!record_unchanged()) {
        io_send_sw(SW_BUSY);
        return;
    }
    /* The record first: a write cut between the two leaves a key that does not sign. */
    store_mark(g_record.key, &g_record.mark);
    set_key_state(g_record.key, KEY_SIGNING);
    io_send_sw(SW_OK);
}

/* An export comes back: on the install that made it, or on the next one after an update. */
int handler_import_record(const uint8_t *d) {
    uint32_t key = U4BE(d, 0);
    uint8_t tag[32], diff = 0;
    mark_t old;
    if (g_pending) {
        return io_send_sw(SW_BUSY);
    }
    if (key >= MAX_KEYS || (d[84] & ~3) != 0) {
        return io_send_sw(SW_BAD_IMPORT);
    }
    if (N_nv.enabled != 1 || memcmp((const void *) N_nv.genesis_root, d + 52, 32) != 0) {
        return io_send_sw(SW_NOT_ENABLED);
    }
    if (record_tag(key, d, tag) != CX_OK) {
        return io_send_sw(SW_BAD_STATE);
    }
    for (int i = 0; i < 32; i++) {
        diff |= tag[i] ^ d[RECORD_BODY + i];
    }
    if (diff != 0) {
        return io_send_sw(SW_BAD_IMPORT);
    }
    /* Never below what this install holds: here an older export can't lower the record. If that
     * record can't be read, the export is all there is, as after an update. */
    (void) load_mark(key, &old);
    g_record.mark = old;
    if (d[84] & 1) {
        uint64_t source = le64(d + 85), target = le64(d + 93);
        g_record.mark.source = (old.has_attestation && old.source > source) ? old.source : source;
        g_record.mark.target = (old.has_attestation && old.target > target) ? old.target : target;
        g_record.mark.has_attestation = 1;
    }
    if (d[84] & 2) {
        uint64_t slot = le64(d + 101);
        g_record.mark.block_slot = (old.has_block && old.block_slot > slot) ? old.block_slot : slot;
        g_record.mark.has_block = 1;
    }
    g_record.key = key;
    screen_action("Import record", "and start key");
    show_record(key, &g_record.mark);
    g_pending = true;
    ui_confirm(3, record_choice);
    return 0;
}

#ifdef TEST_BUILD
/* Test builds only: raise a record, and forget everything between two test cases. The reset also
 * starts every derived key, which a release build does one press at a time. */
int handler_import_mark(const uint8_t *d) {
    uint32_t key = U4BE(d, 0);
    mark_t m;
    if (key >= SLOTS) {
        return io_send_sw(SW_BAD_KEY);
    }
    if (N_nv.enabled != 1 || memcmp((const void *) N_nv.genesis_root, d + 30, 32) != 0) {
        return io_send_sw(SW_NOT_ENABLED);
    }
    (void) load_mark(key, &m);
    uint64_t slot = le64(d + 6), source = le64(d + 14), target = le64(d + 22);
    if (d[4]) {
        m.block_slot = (m.has_block && m.block_slot > slot) ? m.block_slot : slot;
        m.has_block = 1;
    }
    if (d[5]) {
        m.source = (m.has_attestation && m.source > source) ? m.source : source;
        m.target = (m.has_attestation && m.target > target) ? m.target : target;
        m.has_attestation = 1;
    }
    store_mark(key, &m);
    return io_send_sw(SW_OK);
}

int handler_reset(void) {
    share_t none;
    memset(&none, 0, sizeof(none));
    for (int i = 0; i < SLOTS; i++) {
        clear_marks(i);
    }
    for (int i = 0; i < MAX_SHARES; i++) {
        nvm_write((void *) &N_nv.shares[i].share, &none, sizeof(none));
    }
    states_t started;
    uint32_t once = STARTED_ONCE;
    nvm_write((void *) &N_nv.started_once, &once, sizeof(once));
    memset(started.state, KEY_SIGNING, sizeof(started.state));
    started.check = fnv1a(started.state, sizeof(started.state));
    nvm_write((void *) &N_nv.states, &started, sizeof(started));
    forget_signing_sks();
    return io_send_sw(SW_OK);
}
#endif
