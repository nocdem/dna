/**
 * @file nodus/tests/test_light_root.c
 * @brief Wallet node-list plan (docs/plans/approved/2026-12-29-wallet-node-
 *        list.md 6.2, 12.1), package L1: the three pure decisions of the
 *        light client's trust root, src/client/nodus_light_root.{h,c}.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. nodus_light_root_decide — steps 1-4 of THE TRUST ROOT as a table over
 *     the facts the caller reads: an operator-given root wins over
 *     everything; a stored block that has not expired wins over an attack
 *     lock (step 3 before step 2, K25-10: a lock stops NEW starting points,
 *     not the stored one); an attack lock with an expired or missing store
 *     keeps the store; with no lock the expired store and the first start
 *     take the automatic root; an operator root that has expired is
 *     refused when no automatic root is allowed, and only then; NULL.
 *  B. nodus_light_root_tally_* — K25-12: the first answer sets the hash,
 *     the second equal answer makes two; a different hash is a
 *     disagreement and stays one (a later equal answer does not undo it);
 *     a node id makes the same node under two addresses count once, and
 *     the same node with two hashes a disagreement; no id: every answer
 *     counts; a tally holds NODUS_LIGHT_ROOT_TALLY_IDS_MAX distinct nodes
 *     and the next one is NOT counted; `enough` needs the number asked for.
 *  C. nodus_light_root_valset_has_key / _pin_of / _valset_pin — a key of the
 *     set is found (the first, a middle and the last validator); a key that
 *     differs in its first, middle or last byte is not; a validator whose
 *     key is absent (`present` false) never matches; the pin is the
 *     SHA3-512 of the key and equals nodus_fingerprint of the same key
 *     (the value a node's identity is pinned by) and an OpenSSL SHA3-512
 *     computed here; NULL arguments.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The table of A is this test's reading of K25-10 / K25-12 / K25-2; the
 *    program's own cases (root_pick_at, root_auto over mock nodes) are in
 *    test_nodus_light, which runs unchanged and covers the wiring.
 *  - The keys of C are patterns, not ML-DSA keys: the decision compares
 *    bytes and hashes them, it never verifies a signature.
 *  - SHA3-512 is checked against OpenSSL's EVP_sha3_512 and against
 *    nodus_fingerprint (two other implementations of the one hash); a wrong
 *    pin function that returned a fixed value would fail both.
 *
 * Compile flags: none. Environment: none. No port, no file, no thread.
 * Leaves behind: nothing.
 */

#include "client/nodus_light_root.h"

#include "crypto/nodus_sign.h"           /* nodus_fingerprint */

#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── A. where the root comes from ───────────────────────────────────── */

typedef struct {
    const char                *name;
    nodus_light_root_in_t      in;
    int                        rc;
    nodus_light_root_mode_t    mode;
    nodus_light_root_why_t     why;
} decide_case_t;

static int test_decide(void)
{
    /* in: have_trust_height, attack_uncleared, have_stored_block,
     *     stored_expired, no_auto_root */
    static const decide_case_t t[] = {
        { "operator root wins over an expired store and a lock",
          { true, 3, true, true, true }, 0,
          NODUS_LIGHT_ROOT_FROM_OPERATOR, NODUS_LIGHT_ROOT_WHY_OPERATOR },
        { "operator root, nothing else known",
          { true, 0, false, false, false }, 0,
          NODUS_LIGHT_ROOT_FROM_OPERATOR, NODUS_LIGHT_ROOT_WHY_OPERATOR },
        { "stored block not expired",
          { false, 0, true, false, false }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_STORE_FRESH },
        { "stored block not expired wins over an attack lock",
          { false, 2, true, false, false }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_STORE_FRESH },
        { "stored block not expired, no automatic root allowed",
          { false, 0, true, false, true }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_STORE_FRESH },
        { "expired store and a lock: the store, locked",
          { false, 1, true, true, false }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_LOCKED },
        { "no store and a lock: locked, no new starting point",
          { false, 1, false, false, false }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_LOCKED },
        { "a lock outranks the refusal of an automatic root",
          { false, 1, true, true, true }, 0,
          NODUS_LIGHT_ROOT_FROM_STORE, NODUS_LIGHT_ROOT_WHY_LOCKED },
        { "expired store, no lock: automatic root",
          { false, 0, true, true, false }, 0,
          NODUS_LIGHT_ROOT_FROM_AUTO, NODUS_LIGHT_ROOT_WHY_AUTO_EXPIRED },
        { "first start: automatic root",
          { false, 0, false, false, false }, 0,
          NODUS_LIGHT_ROOT_FROM_AUTO, NODUS_LIGHT_ROOT_WHY_AUTO_FIRST },
        { "stored_expired is not read when no block is stored",
          { false, 0, false, true, false }, 0,
          NODUS_LIGHT_ROOT_FROM_AUTO, NODUS_LIGHT_ROOT_WHY_AUTO_FIRST },
        { "expired store, automatic root forbidden: refused",
          { false, 0, true, true, true }, -1,
          NODUS_LIGHT_ROOT_FROM_STORE,
          NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT },
        { "first start, automatic root forbidden: refused",
          { false, 0, false, false, true }, -1,
          NODUS_LIGHT_ROOT_FROM_STORE,
          NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT },
    };

    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        nodus_light_root_mode_t m = (nodus_light_root_mode_t)99;
        nodus_light_root_why_t  w = (nodus_light_root_why_t)99;
        int rc = nodus_light_root_decide(&t[i].in, &m, &w);

        if (rc != t[i].rc || w != t[i].why ||
            (t[i].rc == 0 && m != t[i].mode)) {
            fprintf(stderr, "decide case \"%s\": rc %d mode %d why %d, "
                    "expected rc %d mode %d why %d\n", t[i].name, rc, (int)m,
                    (int)w, t[i].rc, (int)t[i].mode, (int)t[i].why);
            return 1;
        }
        g_checks++;
    }
    {
        nodus_light_root_in_t in = {0};
        nodus_light_root_mode_t m;
        nodus_light_root_why_t w;
        CHECK(nodus_light_root_decide(NULL, &m, &w) == -1, "decide NULL in");
        CHECK(nodus_light_root_decide(&in, NULL, &w) == -1, "decide NULL mode");
        CHECK(nodus_light_root_decide(&in, &m, NULL) == -1, "decide NULL why");
    }
    return 0;
}

/* ── B. do the answers agree ────────────────────────────────────────── */

static void hash_of(uint8_t h[CMT_TMHASH_SIZE], uint8_t seed)
{
    for (size_t i = 0; i < CMT_TMHASH_SIZE; i++)
        h[i] = (uint8_t)(seed + i);
}

static void id_of(uint8_t id[64], uint8_t seed)
{
    memset(id, seed, 64);
}

static int test_tally(void)
{
    nodus_light_root_tally_t t;
    uint8_t ha[CMT_TMHASH_SIZE], hb[CMT_TMHASH_SIZE];
    uint8_t ia[64], ib[64];

    hash_of(ha, 1);
    hash_of(hb, 2);
    id_of(ia, 0xA1);
    id_of(ib, 0xB2);

    /* no id: every answer counts, two equal answers are enough */
    nodus_light_root_tally_init(&t);
    CHECK(!nodus_light_root_tally_enough(&t, 2), "empty tally is not enough");
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "first answer counted");
    CHECK(!nodus_light_root_tally_enough(&t, 2), "one answer is not two");
    CHECK(nodus_light_root_tally_enough(&t, 1), "one answer is one");
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "second equal answer counted");
    CHECK(t.answers == 2, "two answers");
    CHECK(nodus_light_root_tally_enough(&t, 2), "two answers are enough");
    CHECK(!nodus_light_root_tally_enough(&t, 3), "two answers are not three");
    {
        nodus_light_root_tally_t empty;
        nodus_light_root_tally_init(&empty);
        CHECK(!nodus_light_root_tally_enough(&empty, 0),
              "an empty tally is never enough, whatever number is asked");
    }

    /* a different hash: a disagreement, and it stays one */
    nodus_light_root_tally_init(&t);
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "A counted");
    CHECK(nodus_light_root_tally_add(&t, NULL, hb) ==
              NODUS_LIGHT_ROOT_TALLY_DISAGREE, "B disagrees");
    CHECK(!nodus_light_root_tally_enough(&t, 1), "disagreed is never enough");
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_DISAGREE,
          "a later equal answer does not undo the disagreement");
    CHECK(nodus_light_root_tally_add(&t, NULL, hb) ==
              NODUS_LIGHT_ROOT_TALLY_DISAGREE,
          "nor does a later answer of the other hash");
    CHECK(!nodus_light_root_tally_enough(&t, 1), "still not enough");

    /* the disagreeing answer first: the order does not matter */
    nodus_light_root_tally_init(&t);
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "A");
    CHECK(nodus_light_root_tally_add(&t, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "A again");
    CHECK(nodus_light_root_tally_add(&t, NULL, hb) ==
              NODUS_LIGHT_ROOT_TALLY_DISAGREE,
          "a third answer of another hash after two equal ones: no majority");
    CHECK(!nodus_light_root_tally_enough(&t, 2),
          "two against one is not a majority (K25-12)");

    /* with ids: the same node under two addresses counts once */
    nodus_light_root_tally_init(&t);
    CHECK(nodus_light_root_tally_add(&t, ia, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "node A counted");
    CHECK(nodus_light_root_tally_add(&t, ia, ha) ==
              NODUS_LIGHT_ROOT_TALLY_REPEAT, "node A again: not counted");
    CHECK(t.answers == 1, "one answer");
    CHECK(!nodus_light_root_tally_enough(&t, 2),
          "one node twice is not two nodes");
    CHECK(nodus_light_root_tally_add(&t, ib, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "node B counted");
    CHECK(nodus_light_root_tally_enough(&t, 2), "two different nodes");

    /* the same node with two hashes contradicts itself */
    nodus_light_root_tally_init(&t);
    CHECK(nodus_light_root_tally_add(&t, ia, ha) ==
              NODUS_LIGHT_ROOT_TALLY_COUNTED, "A counted");
    CHECK(nodus_light_root_tally_add(&t, ia, hb) ==
              NODUS_LIGHT_ROOT_TALLY_DISAGREE, "same node, other hash");

    /* a full tally does not count the next distinct node */
    nodus_light_root_tally_init(&t);
    for (unsigned i = 0; i < NODUS_LIGHT_ROOT_TALLY_IDS_MAX; i++) {
        uint8_t id[64];
        id_of(id, 0);
        id[0] = (uint8_t)i;
        id[1] = 0x5A;
        CHECK(nodus_light_root_tally_add(&t, id, ha) ==
                  NODUS_LIGHT_ROOT_TALLY_COUNTED, "distinct node counted");
    }
    {
        uint8_t id[64];
        id_of(id, 0);
        id[0] = 0xEE;
        id[1] = 0x5A;
        CHECK(nodus_light_root_tally_add(&t, id, ha) ==
                  NODUS_LIGHT_ROOT_TALLY_FULL, "the next distinct node: full");
        CHECK(t.answers == NODUS_LIGHT_ROOT_TALLY_IDS_MAX,
              "a full tally did not count the extra node");
    }

    CHECK(nodus_light_root_tally_add(NULL, NULL, ha) ==
              NODUS_LIGHT_ROOT_TALLY_ARGUMENT, "NULL tally");
    CHECK(nodus_light_root_tally_add(&t, NULL, NULL) ==
              NODUS_LIGHT_ROOT_TALLY_ARGUMENT, "NULL hash");
    CHECK(!nodus_light_root_tally_enough(NULL, 1), "NULL tally is not enough");
    return 0;
}

/* ── C. is a key in the set, and what is its pin ────────────────────── */

#define NV 5u

static int test_keys(void)
{
    static uint8_t keys[NV + 1][NODUS_PK_BYTES];
    static cmt_validator_t vals[NV];
    cmt_validator_set_t vs;
    uint8_t pin[64], want[64], fp_pin[64];
    unsigned mdlen = 0;

    for (unsigned i = 0; i <= NV; i++)
        for (size_t j = 0; j < NODUS_PK_BYTES; j++)
            keys[i][j] = (uint8_t)(i * 29u + j * 7u + 3u);
    memset(&vs, 0, sizeof(vs));
    memset(vals, 0, sizeof(vals));
    for (unsigned i = 0; i < NV; i++) {
        vals[i].pub_key.present = true;
        memcpy(vals[i].pub_key.key, keys[i], NODUS_PK_BYTES);
        vals[i].voting_power = 10;
    }
    vs.validators = vals;
    vs.validators_cap = NV;
    vs.validators_len = NV;

    for (unsigned i = 0; i < NV; i++)
        CHECK(nodus_light_root_valset_has_key(&vs, keys[i]),
              "every validator's own key is found");
    CHECK(!nodus_light_root_valset_has_key(&vs, keys[NV]),
          "a key of no validator is not found");
    {
        uint8_t k[NODUS_PK_BYTES];
        const size_t at[3] = { 0, NODUS_PK_BYTES / 2, NODUS_PK_BYTES - 1 };
        for (int a = 0; a < 3; a++) {
            memcpy(k, keys[2], NODUS_PK_BYTES);
            k[at[a]] ^= 0x01;
            CHECK(!nodus_light_root_valset_has_key(&vs, k),
                  "a key differing in one byte is not found");
        }
    }
    /* a validator without a key never matches, not even an all-zero key */
    vals[1].pub_key.present = false;
    CHECK(!nodus_light_root_valset_has_key(&vs, keys[1]),
          "a validator whose key is not present never matches");
    {
        uint8_t zero[NODUS_PK_BYTES];
        memset(zero, 0, sizeof(zero));
        memset(vals[1].pub_key.key, 0, NODUS_PK_BYTES);
        CHECK(!nodus_light_root_valset_has_key(&vs, zero),
              "an absent key is not the all-zero key");
    }
    vals[1].pub_key.present = true;
    memcpy(vals[1].pub_key.key, keys[1], NODUS_PK_BYTES);
    vs.validators_len = 0;
    CHECK(!nodus_light_root_valset_has_key(&vs, keys[0]), "an empty set");
    vs.validators_len = NV;

    CHECK(!nodus_light_root_valset_has_key(NULL, keys[0]), "NULL set");
    CHECK(!nodus_light_root_valset_has_key(&vs, NULL), "NULL key");

    /* the pin: SHA3-512 of the key, by three implementations */
    CHECK(nodus_light_root_pin_of(keys[3], pin) == 0, "pin computed");
    CHECK(EVP_Digest(keys[3], NODUS_PK_BYTES, want, &mdlen, EVP_sha3_512(),
                     NULL) == 1 && mdlen == 64, "OpenSSL SHA3-512");
    CHECK(memcmp(pin, want, 64) == 0, "the pin is OpenSSL's SHA3-512");
    {
        nodus_pubkey_t pk;
        nodus_key_t fp;
        memcpy(pk.bytes, keys[3], NODUS_PK_BYTES);
        CHECK(nodus_fingerprint(&pk, &fp) == 0, "nodus_fingerprint");
        memcpy(fp_pin, fp.bytes, 64);
        CHECK(memcmp(pin, fp_pin, 64) == 0,
              "the pin is nodus_fingerprint of the same key");
    }
    CHECK(nodus_light_root_pin_of(NULL, pin) == -1, "pin of NULL");
    CHECK(nodus_light_root_pin_of(keys[3], NULL) == -1, "pin into NULL");

    /* the two together */
    memset(pin, 0xCC, sizeof(pin));
    CHECK(nodus_light_root_valset_pin(&vs, keys[4], pin) == 1,
          "a validator's key: 1");
    CHECK(EVP_Digest(keys[4], NODUS_PK_BYTES, want, &mdlen, EVP_sha3_512(),
                     NULL) == 1 && memcmp(pin, want, 64) == 0,
          "and its pin");
    memset(pin, 0xCC, sizeof(pin));
    CHECK(nodus_light_root_valset_pin(&vs, keys[NV], pin) == 0,
          "a stranger's key: 0");
    {
        uint8_t untouched[64];
        memset(untouched, 0xCC, sizeof(untouched));
        CHECK(memcmp(pin, untouched, 64) == 0,
              "the pin is left alone when the key is not in the set");
    }
    CHECK(nodus_light_root_valset_pin(NULL, keys[0], pin) == -1, "NULL set");
    CHECK(nodus_light_root_valset_pin(&vs, NULL, pin) == -1, "NULL key");
    CHECK(nodus_light_root_valset_pin(&vs, keys[0], NULL) == -1, "NULL pin");
    return 0;
}

int main(void)
{
    printf("=== nodus_light_root: the trust root's pure decisions ===\n");
    if (test_decide() != 0) return 1;
    if (test_tally() != 0) return 1;
    if (test_keys() != 0) return 1;
    printf("=== test_light_root: %d checks passed ===\n", g_checks);
    return 0;
}
