// HIDERING Phase 5 — FROZEN post-quantum derivation vector (liboqs upgrade guard).
//
// Standalone (built like pqc_test.cpp / pq_keygen_test.cpp).
//
// WHY THIS EXISTS. liboqs exposes no derandomised keygen for ML-DSA-87, so
// pqc_keygen_from_seed derives it by driving liboqs' `randombytes` hook with a SHAKE256
// stream. That makes the derived key a function not only of our seed but of HOW MANY BYTES,
// AND IN WHAT ORDER, liboqs' ML-DSA implementation happens to read from that hook.
//
// liboqs 0.16.0 switched the ML-DSA backend to mldsa-native. Had that backend read entropy
// differently, THE SAME 25-WORD SEED WOULD HAVE DERIVED A DIFFERENT BQ ADDRESS after the
// upgrade — silently re-creating M-4, the bug where restore-from-seed could not reach your
// funds. That is the risk this file exists to catch, and it is why the 0.15.0 -> 0.16.0
// upgrade was gated on replaying it.
//
// THE LEVEL-3 VALUES (ML-KEM-768 / ML-DSA-65) HELD ON BOTH VERSIONS. They were generated on
// 0.15.0 (submodule 97f6b86b1b6d109cfd43cf276ae39c2e776aed80) and re-measured BIT-FOR-BIT on
// 0.16.0 (submodule 5a1a854b0dc9f2141bdc771c555ee60c37950183, the current pin) before the bump
// was taken. Not luck: both backends draw exactly one 32-byte block from the RNG hook and then
// apply the FIPS 204-specified xi -> (pk, sk) derivation, which is deterministic. See
// docs/audit/liboqs_0.16.0_upgrade_gate.md §8.
//
// THE VALUES NOW IN THIS FILE ARE LEVEL 5 (PQ-4, see regeneration (3) below) and were measured
// on 0.16.0 only. The next liboqs bump must replay them before it is taken, exactly as the
// 0.15.0 -> 0.16.0 bump replayed the level-3 ones.
//
// Re-run this test after ANY liboqs bump, before shipping it. If it fails, the upgrade is NOT
// safe to take as-is: it would strand every existing BQ wallet, and needs a migration plan
// rather than a version bump.
//
// FOUR DELIBERATE REGENERATIONS HAVE HAPPENED.
//
// (4) 5 December 2026 — spec 2f (docs/audit/spec_2f_bq_hybrid_mldsa87_slhdsa256s.md, approved by
// the operator: hybrid ML-DSA-87 + SLH-DSA-SHA2-256s, NIST level 5). The authorisation type and
// the address auth_ver became 0x03, and the address commitment now covers the SLH-DSA key too.
// What MOVED, by design: the BQ address (same length, 2298; new first block, which holds
// auth_ver, and new digest, which holds the commitment), the subaddress (3,9) authorisation
// commitment and the v2 binding tag (both functions of the type byte, the first also of the new
// key). What did NOT move, and must not: every ML-KEM / ML-DSA key (raw-seed, account,
// per-output, subaddress (3,9) identity), the recovery/view keys, the binding blind and the v1
// tag — the evidence that no existing derivation changed. NEW vectors pin the SLH-DSA keys of
// (0,0) and (3,9) (a third derivation over the randombytes hook) and the number of bytes the
// SLH-DSA keygen reads from it (96, in one call). Measured on liboqs 0.16.0
// (5a1a854b0dc9f2141bdc771c555ee60c37950183).
//
// (3) 3 December 2026 — PQ-4 (decision of the operator: option A, the highest standardised
// level). ML-KEM-768 -> ML-KEM-1024 and ML-DSA-65 -> ML-DSA-87, authorisation type 0x01 -> 0x02,
// address auth_ver 0x01 -> 0x02. This is a change of ALGORITHM, so every value that is a
// function of an ML-KEM or ML-DSA key moved, by design: the raw-seed keys, the account keys,
// the BQ address (length 1770 -> 2298, and the first base58 block, which holds auth_ver), the
// subaddress (3,9) identity key, its authorisation commitment (also a function of the type
// byte), the per-output key and both binding tags. Measured on liboqs 0.16.0 only (submodule
// 5a1a854b0dc9f2141bdc771c555ee60c37950183); there is no earlier version of these values.
// What did NOT move, and why that matters:
//   - V_RECOVERY_KEY, V_VIEW_SK (test setup) and V_AUTH_BLIND (a pure hash of the shared
//     secret and the index): none of them involves ML-KEM or ML-DSA, and all three are
//     byte-identical — the evidence that only the algorithm changed, not our derivations;
//   - the BQ address string past its first 11 characters: the Ed25519 spend and view keys it
//     encodes are unchanged.
// liboqs' ML-DSA-87 keygen draws exactly ONE 32-byte block from the RNG hook (xi), like
// ML-DSA-65 did — measured with a counting hook on 0.16.0 — so the derivation stays the
// deterministic FIPS 204 xi -> (pk, sk) map and the drift guard below keeps its meaning.
//
// (2) 12 September 2026 — spec 2e (docs/audit/spec_2e_bq_address_auth_binding.md). The BQ
// address payload gained an auth_ver byte and a 32-byte authorisation commitment, so the
// ADDRESS vector moved (length 1770 -> 1770, new head, new digest). Nothing else did: the
// ML-KEM/ML-DSA account key digests below are byte-identical across that change, which is the
// evidence that only the address ENCODING moved and not any derivation. New vectors pin the
// per-subaddress ML-DSA identity key (a new hot path over the randombytes hook), the
// authorisation commitment, the binding blind and the v2 binding tag.
//
// (1) 12 September 2026 — audit CRIT-4, decision R2a
// (docs/audit/design_2c_pq_root_shor_resistance.md). The post-quantum keys used to be derived
// from the Ed25519 spend key; they are now derived from an independent root secret with its
// own mnemonic. That is a change of INPUT, not of derivation, so only the ACCOUNT-LEVEL
// vectors below were regenerated (they are now a function of V_PQ_ROOT, and V_PQ_ROOT is
// deliberately NOT equal to V_RECOVERY_KEY — otherwise this test would still pass against
// the vulnerable code). The raw-seed vectors (V_RAW_*) and the per-output vectors
// (V_OUT7_*, V_BIND_TAG) were NOT touched: they sit below the change and are exactly what
// isolates a liboqs drift from one of our own. If one of THOSE moves, it is not this fix.
//
// The rule the header states stands: never edit an expected value to make a failing test
// pass. Regenerate only against a written decision, and say which values and why, here.
//
// Note what pq_keygen_test does NOT cover: it checks that two derivations agree with each
// other inside ONE build, which stays true even if the whole derivation shifts. Only a
// frozen vector catches a cross-version change. See
// docs/audit/liboqs_0.16.0_upgrade_gate.md.
//
// The seed material here is a published constant chosen for this test. It is not, and must
// never be, a real wallet seed.
#include <cstdio>
#include <cstring>
#include <string>

#include <oqs/oqs.h>

#include <vector>

#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "crypto/pqc.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"

using namespace cryptonote;
using namespace crypto::pqc;

// ---------------------------------------------------------------------------------------
// FROZEN VECTOR — level 5 (ML-KEM-1024 / ML-DSA-87), regenerated 3 December 2026 for PQ-4 on
// liboqs 0.16.0 (5a1a854b0dc9f2141bdc771c555ee60c37950183). The level-3 values it replaces had
// been verified identical on 0.15.0 and 0.16.0 (8 and 13 September 2026).
// Do not edit to make a failing test pass: a mismatch is the signal this file exists to
// produce.
// ---------------------------------------------------------------------------------------

// Test recovery key = the account's spend secret key (already reduced).
static const char *V_RECOVERY_KEY =
  "377a478a20a052d8ec70cc8620fb41e72032435465768798a9bacbdcedfe0f00";
static const char *V_VIEW_SK =
  "190f77729964bef50b83775a0ea0a20002cc918da993186d582d9e2276b39c04";
// audit CRIT-4 / decision R2a: the post-quantum root, the SECOND seed. Raw entropy, never
// reduced mod l, and chosen distinct from V_RECOVERY_KEY on purpose — with the two equal,
// this vector could not tell the fixed derivation apart from the vulnerable one.
static const char *V_PQ_ROOT =
  "b7104c2e5d1f83a6c904e27b3af85160d2c73e94a1580bf6372ed0c845b9e719";

// The user-visible artifact: the BQ... address this seed must always produce. Regenerated
// 5 Dec 2026 for spec 2f, see (4): only the first 11 characters (auth_ver) and the digest
// (commitment) moved; length and the middle of the string are byte-identical.
static const char *V_BQ_ADDRESS_PREFIX = "BQQqMCFHrb2LTrRAFBheoxESucC4ikKr8dPKhWzJ1rgyfqwmQpnmgrFVjtZpAeq8y";
static const size_t V_BQ_ADDRESS_LEN = 2298;
// Keccak-256 of the whole address string, so the full 2298 chars are pinned, not just the head.
static const char *V_BQ_ADDRESS_KECCAK =
  "42ce446e9dffca69135a421dc482f08e2161c4773cd5bbd4ff52e22046e0fc71";

// Account-level keys derived from V_PQ_ROOT (Keccak-256 fingerprints). REGENERATED
// 12 Sep 2026 for CRIT-4 / R2a — see the header. Everything below the account level was
// re-measured at the same time and came back byte-identical, which is what says the
// derivation itself did not move.
static const char *V_MLKEM_PK_KECCAK = "707804b04f31b949a745ff2be967c940c7f15a8e02dd2c177558a18129ae5a44";
static const char *V_MLKEM_SK_KECCAK = "949c47b290e4c0c15b2458a94b689326d8732598cdd9b18ec5c4f0ff85a6564b";
static const char *V_MLDSA_PK_KECCAK = "70f43e3438a4a95795c3493e1256ecf2446aab57ffa36060dcbd6a1791671eac";
static const char *V_MLDSA_SK_KECCAK = "1fc254c388def672ad47d1d9e713216fe08cb7bc4ca5887cc360d7ee68f2b0f7";
static const char *V_MLKEM_PK_HEAD16 = "9975281a8422f94263deb542ef8a8147";
static const char *V_MLDSA_PK_HEAD16 = "f5e78b04abe2fda889f32d61972aa673";

// Raw-seed derivation, isolating liboqs from Monero's key derivation: seed[i] = 0xA0 + i.
static const char *V_RAW_MLKEM_PK_KECCAK = "0362146d13463e49929130fff69d954cad0af5ae4a57971cf847f6f5cd2a6bfe";
static const char *V_RAW_MLDSA_PK_KECCAK = "28060c3bb9e0e6af3d6dcfa32dfa54786296bb442ca76f64767cbe6a1685f7c8";

// Per-output ML-DSA-87 key from (shared secret 0x5A^i, output index 7). This is the hot path
// of a BQ spend: if it moves, previously created BQ outputs become unspendable.
static const char *V_OUT7_MLDSA_PK_KECCAK = "6c7f0afdee7a05fc1aa5b92719a5c5894e507eccd99e3ea9728581a84157bd8a";

// Binding tag over output key 0x33+i and that per-output ML-DSA key (the pre-2e check c).
static const char *V_BIND_TAG = "538bd95ae6d9fd5f7a4cf02a9dceb194e58ec4c3203c74b1430480475695d90c";

// ---- spec 2e ---------------------------------------------------------------------------
// The ML-DSA-87 IDENTITY key of BQ subaddress (3,9). This is the hot path of a BQ spend under
// spec 2e, and it drives liboqs' randombytes hook exactly as the account key does: if the
// backend's read pattern moves, every BQ output already created becomes unspendable.
static const char *V_SUB39_IDPK_KECCAK = "e1de3090301665aaee9f1b015f4b660e19522d3694bdf880d2716169e69cd027";
static const char *V_SUB39_IDSK_KECCAK = "9dc3a6fa7891e8030222ef911dc2e99cc1ba4c388c1994312f14c1e03978aac0";
// The address-level commitment (pure hash). Spec 2f: over (3,9)'s ML-DSA AND SLH-DSA keys,
// type 0x03 — regenerated 5 Dec 2026, see (4).
static const char *V_SUB39_AUTH_COMMIT = "a6eebe89e2da4e47e3154c3dd5e96a52d7d6c5aaa6913ebd5b35b19697028d20";
// The per-output binding blind for (shared secret 0x5A^i, output index 7) (pure hash).
static const char *V_AUTH_BLIND = "aced0ef294e54233dcffb460367d6e4778923e03e7fca999cc8725ace1d6e1db";
// The v2 binding tag over output key 0x33+i, that commitment and that blind (validator check c).
// Regenerated 5 Dec 2026 (type byte 0x03 and the new commitment), see (4).
static const char *V_BIND_TAG_V2 = "571064786b99837543bf41964cbab969892ae5d6361a3428ce24fe096351cf01";

// ---- spec 2f ---------------------------------------------------------------------------
// The SLH-DSA-SHA2-256s identity keys, derived from V_PQ_ROOT for (0,0) and (3,9). Never stored
// (spec 2f §3.2): every BQ spend re-derives them, so if this moves, every BQ output already
// created becomes unspendable — the same stakes as the ML-DSA identity key above.
static const char *V_SLH00_PK =
  "7a0dc2f5638ce3f24095c0ab6a2256f9917ffe1cfbd022f754998fb6ee327cc846f51f9f5e1806e35df7771d504afb987dd410e2f11b389d50bdbbfaf4a768e1";
static const char *V_SUB39_SLHPK =
  "47faafdf8c94d3dbec3b04bb6b4dd8fd74d4cb42f0092915bc0c74441ee2a0f84842fd1f1a664068f573a90ed64605f71fd45a2900aeebde0d4a419d584130c7";
static const char *V_SUB39_SLHSK_KECCAK = "09972e71804e27a64fc515aa2e170534c13a863d687e445537d5294c84fe895d";
// What liboqs' SLH-DSA-SHA2-256s keygen reads from the randombytes hook: one call, 96 bytes.
static const size_t V_SLH_KEYGEN_RNG_CALLS = 1;
static const size_t V_SLH_KEYGEN_RNG_BYTES = 96;

// ---------------------------------------------------------------------------------------

static std::string hexs(const void *p, size_t n)
{
  static const char *H = "0123456789abcdef";
  std::string o; const uint8_t *b = (const uint8_t *)p;
  for (size_t i = 0; i < n; ++i) { o += H[b[i] >> 4]; o += H[b[i] & 15]; }
  return o;
}

static std::string keccak_hex(const void *p, size_t n)
{
  crypto::hash h;
  crypto::cn_fast_hash(p, n, h);
  return hexs(&h, 32);
}

static bool eq(const char *what, const std::string &got, const char *want)
{
  if (got == want)
    return true;
  printf("FAIL: %s changed\n      expected %s\n      got      %s\n", what, want, got.c_str());
  return false;
}

static void fill_recovery_key(crypto::secret_key &rec)
{
  for (int i = 0; i < 32; ++i)
    ((uint8_t *)rec.data)[i] = (uint8_t)(0x11 * (i + 1));
  sc_reduce32((uint8_t *)rec.data);
}

// audit CRIT-4 / decision R2a — the fixed post-quantum root behind the account vectors.
static bool fill_pq_root(crypto::secret_key &root)
{
  for (int i = 0; i < 32; ++i)
  {
    unsigned byte = 0;
    if (sscanf(V_PQ_ROOT + 2 * i, "%2x", &byte) != 1) return false;
    ((uint8_t *)root.data)[i] = (uint8_t)byte;
  }
  return true;
}

// The account-level vector: the seeds a user would restore from must still reach the same
// BQ address and the same post-quantum keys. Since CRIT-4 that is TWO seeds — the classic
// one for the Ed25519 half, the post-quantum root for everything BQ.
static bool test_account_vector()
{
  crypto::secret_key rec, root;
  fill_recovery_key(rec);
  if (!fill_pq_root(root)) { printf("FAIL: cannot parse V_PQ_ROOT\n"); return false; }

  account_base acc;
  acc.generate(rec, true /*recover*/);
  if (!eq("test recovery key (test setup, not liboqs)", hexs(acc.get_keys().m_spend_secret_key.data, 32), V_RECOVERY_KEY))
    return false;
  if (!eq("view secret key (test setup, not liboqs)", hexs(acc.get_keys().m_view_secret_key.data, 32), V_VIEW_SK))
    return false;

  if (memcmp(&root, &acc.get_keys().m_spend_secret_key, sizeof(crypto::secret_key)) == 0)
  { printf("FAIL: V_PQ_ROOT equals the spend key — this vector could not detect CRIT-4\n"); return false; }
  if (!generate_pq_keys(acc.get_keys_nonconst(), root)) { printf("FAIL: generate_pq_keys\n"); return false; }
  const account_keys &k = acc.get_keys();

  bool ok = true;
  const std::string addr = get_pq_address_str(k, MAINNET);
  if (addr.size() != V_BQ_ADDRESS_LEN)
  { printf("FAIL: BQ address length changed: expected %zu, got %zu\n", V_BQ_ADDRESS_LEN, addr.size()); ok = false; }
  if (addr.compare(0, strlen(V_BQ_ADDRESS_PREFIX), V_BQ_ADDRESS_PREFIX) != 0)
  { printf("FAIL: BQ address head changed\n      expected %s...\n      got      %.65s...\n", V_BQ_ADDRESS_PREFIX, addr.c_str()); ok = false; }
  ok &= eq("BQ address (full string)", keccak_hex(addr.data(), addr.size()), V_BQ_ADDRESS_KECCAK);

  ok &= eq("ML-KEM-1024 public key", keccak_hex(k.pq_keys->kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES), V_MLKEM_PK_KECCAK);
  ok &= eq("ML-KEM-1024 secret key", keccak_hex(k.pq_keys->kyber_sk, ML_KEM_1024_SECRET_KEY_BYTES), V_MLKEM_SK_KECCAK);
  ok &= eq("ML-DSA-87 public key",  keccak_hex(k.pq_dilithium->dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES), V_MLDSA_PK_KECCAK);
  ok &= eq("ML-DSA-87 secret key",  keccak_hex(k.pq_dilithium->dilithium_sk, ML_DSA_87_SECRET_KEY_BYTES), V_MLDSA_SK_KECCAK);
  ok &= eq("ML-KEM-1024 public key (first 16 bytes)", hexs(k.pq_keys->kyber_pk, 16), V_MLKEM_PK_HEAD16);
  ok &= eq("ML-DSA-87 public key (first 16 bytes)",  hexs(k.pq_dilithium->dilithium_pk, 16), V_MLDSA_PK_HEAD16);

  // spec 2f: the (0,0) SLH-DSA key the address commitment covers
  pq_slh_keys slh00{};
  if (!generate_pq_slh_keys(k, subaddress_index{0, 0}, slh00)) { printf("FAIL: generate_pq_slh_keys (0,0)\n"); return false; }
  ok &= eq("SLH-DSA-SHA2-256s public key of (0,0)", hexs(slh00.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES), V_SLH00_PK);
  std::array<uint8_t, 32> c00{};
  if (!compute_pq_auth_commit(k, subaddress_index{0, 0}, c00) || !k.m_account_address.pq_auth_commit
      || c00 != *k.m_account_address.pq_auth_commit)
  { printf("FAIL: the primary address commitment is not the (0,0) commitment\n"); ok = false; }

  if (ok)
    printf("PASS: account vector — the two seeds still derive the same BQ address and the same ML-KEM/ML-DSA keys\n");
  return ok;
}

// Spec 2e — the recipient-held authorisation factor: the per-subaddress ML-DSA-87 identity key
// (a second derandomised path over liboqs' randombytes hook, so a second drift canary), and the
// three pure hashes the consensus binding is made of.
static bool test_auth_vector()
{
  crypto::secret_key rec, root;
  fill_recovery_key(rec);
  if (!fill_pq_root(root)) { printf("FAIL: cannot parse V_PQ_ROOT\n"); return false; }
  account_base acc;
  acc.generate(rec, true /*recover*/);
  if (!generate_pq_keys(acc.get_keys_nonconst(), root)) { printf("FAIL: generate_pq_keys\n"); return false; }

  bool ok = true;
  pq_dilithium_keys id{};
  const subaddress_index idx{3, 9};
  if (!generate_pq_identity_keys(acc.get_keys(), idx, id)) { printf("FAIL: generate_pq_identity_keys\n"); return false; }
  ok &= eq("BQ subaddress (3,9) ML-DSA-87 identity public key",
           keccak_hex(id.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES), V_SUB39_IDPK_KECCAK);
  ok &= eq("BQ subaddress (3,9) ML-DSA-87 identity secret key",
           keccak_hex(id.dilithium_sk, ML_DSA_87_SECRET_KEY_BYTES), V_SUB39_IDSK_KECCAK);

  pq_slh_keys slh{};
  if (!generate_pq_slh_keys(acc.get_keys(), idx, slh)) { printf("FAIL: generate_pq_slh_keys (3,9)\n"); return false; }
  ok &= eq("BQ subaddress (3,9) SLH-DSA-SHA2-256s public key", hexs(slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES), V_SUB39_SLHPK);
  ok &= eq("BQ subaddress (3,9) SLH-DSA-SHA2-256s secret key", keccak_hex(slh.slh_sk, SLH_DSA_256S_SECRET_KEY_BYTES), V_SUB39_SLHSK_KECCAK);
  // the derivation is per index: (3,9) must not be (0,0)'s key, nor (9,3)'s
  pq_slh_keys slh00{}, slh93{};
  if (!generate_pq_slh_keys(acc.get_keys(), {0, 0}, slh00) || !generate_pq_slh_keys(acc.get_keys(), {9, 3}, slh93)
      || !memcmp(slh.slh_pk, slh00.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES) || !memcmp(slh.slh_pk, slh93.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES))
  { printf("FAIL: SLH-DSA subaddress keys are not separated by index\n"); ok = false; }

  uint8_t commit[32];
  if (!pqc_compute_auth_commit(PQ_AUTH_TYPE_MLDSA87_SLHDSA256S, id.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES,
                               slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, commit))
  { printf("FAIL: pqc_compute_auth_commit\n"); return false; }
  ok &= eq("authorisation commitment of BQ subaddress (3,9)", hexs(commit, 32), V_SUB39_AUTH_COMMIT);
  // and the account helper must agree with the primitive
  std::array<uint8_t, 32> commit2{};
  if (!get_pq_auth_commit(acc.get_keys(), idx, commit2) || memcmp(commit, commit2.data(), 32) != 0)
  { printf("FAIL: get_pq_auth_commit disagrees with pqc_compute_auth_commit\n"); ok = false; }

  kyber_shared_secret ss;
  for (int i = 0; i < 32; ++i) ss.ss[i] = (uint8_t)(0x5A ^ i);
  uint8_t blind[32];
  if (!pqc_compute_auth_blind(ss, 7, blind)) { printf("FAIL: pqc_compute_auth_blind\n"); return false; }
  ok &= eq("binding blind (ss 0x5A^i, index 7)", hexs(blind, 32), V_AUTH_BLIND);

  crypto::public_key P;
  for (int i = 0; i < 32; ++i) ((uint8_t *)P.data)[i] = (uint8_t)(0x33 + i);
  uint8_t tag[32];
  pqc_compute_bind_tag_v2(PQ_AUTH_TYPE_MLDSA87_SLHDSA256S, (const uint8_t *)&P, 32, commit, blind, tag);
  ok &= eq("binding tag v2 (validator check c)", hexs(tag, 32), V_BIND_TAG_V2);

  if (ok)
    printf("PASS: spec 2e/2f vector — per-subaddress identity keys (ML-DSA, SLH-DSA), commitment, blind and v2 binding tag unchanged\n");
  return ok;
}

// The same check one level down, on the raw liboqs-facing entry point, so a failure can be
// attributed to liboqs rather than to Monero's key derivation.
static bool test_raw_seed_vector()
{
  uint8_t seed[32];
  for (int i = 0; i < 32; ++i) seed[i] = (uint8_t)(0xA0 + i);

  pq_public_key pk; pq_secret_key sk;
  if (!pqc_keygen_from_seed(seed, sizeof(seed), pk, sk)) { printf("FAIL: pqc_keygen_from_seed\n"); return false; }

  bool ok = true;
  ok &= eq("raw-seed ML-KEM-1024 public key", keccak_hex(pk.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES), V_RAW_MLKEM_PK_KECCAK);
  ok &= eq("raw-seed ML-DSA-87 public key",  keccak_hex(pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES), V_RAW_MLDSA_PK_KECCAK);
  if (ok)
    printf("PASS: raw-seed vector — pqc_keygen_from_seed is unchanged (ML-KEM derand + ML-DSA over the SHAKE256 hook)\n");
  return ok;
}

// Per-output derivation and the binding tag: what a BQ output's spendability depends on.
static bool test_output_vector()
{
  kyber_shared_secret ss;
  for (int i = 0; i < 32; ++i) ss.ss[i] = (uint8_t)(0x5A ^ i);

  pq_public_key opk; pq_secret_key osk;
  if (!pqc_keygen_output_dsa(ss, 7, opk, osk)) { printf("FAIL: pqc_keygen_output_dsa\n"); return false; }

  bool ok = eq("per-output ML-DSA-87 public key (index 7)",
               keccak_hex(opk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES), V_OUT7_MLDSA_PK_KECCAK);

  crypto::public_key P;
  for (int i = 0; i < 32; ++i) ((uint8_t *)P.data)[i] = (uint8_t)(0x33 + i);
  uint8_t tag[32];
  pqc_compute_bind_tag((const uint8_t *)&P, 32, opk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, tag);
  ok &= eq("binding tag (validator check c)", hexs(tag, 32), V_BIND_TAG);

  // The signature is randomised (hedged), so it cannot be pinned — but the key it comes from
  // is pinned above, and it must still verify.
  pq_tx_sig sig;
  const uint8_t msg[32] = {0};
  if (!pqc_tx_sign(msg, sizeof(msg), osk.dilithium_sk, ML_DSA_87_SECRET_KEY_BYTES,
                   opk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, sig)
      || !pqc_tx_verify(msg, sizeof(msg), sig))
  { printf("FAIL: the pinned per-output key no longer signs/verifies\n"); ok = false; }

  if (ok)
    printf("PASS: output vector — per-output ML-DSA-87 key and binding tag unchanged\n");
  return ok;
}

// Spec 2f: how the SLH-DSA-SHA2-256s keygen draws from the randombytes hook. The derived key is a
// function of the NUMBER of bytes read (squeezing SHAKE256 does not depend on how the reads are
// split), so a backend that read more or fewer would silently move every BQ identity key.
// Measured straight on liboqs with a counting hook. MUST run before any pqc_* call: those
// install the project's own hook once per process and it must not be replaced after that.
static size_t g_rng_calls = 0, g_rng_bytes = 0;
static void counting_rng(uint8_t *out, size_t n) { ++g_rng_calls; g_rng_bytes += n; memset(out, 0x42, n); }
static bool test_slh_keygen_rng_reads()
{
  OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_256s);
  if (sig == nullptr) { printf("FAIL: liboqs has no SLH-DSA-SHA2-256s\n"); return false; }
  std::vector<uint8_t> pk(sig->length_public_key), sk(sig->length_secret_key);
  OQS_randombytes_custom_algorithm(counting_rng);
  const bool kg = OQS_SIG_keypair(sig, pk.data(), sk.data()) == OQS_SUCCESS;
  OQS_SIG_free(sig);
  OQS_MEM_cleanse(sk.data(), sk.size());
  if (!kg) { printf("FAIL: SLH-DSA keygen under the counting hook\n"); return false; }
  if (g_rng_calls != V_SLH_KEYGEN_RNG_CALLS || g_rng_bytes != V_SLH_KEYGEN_RNG_BYTES
      || g_rng_bytes != SLH_DSA_256S_KEYGEN_SEED_BYTES)
  {
    printf("FAIL: SLH-DSA-SHA2-256s keygen read pattern changed: expected %zu call(s) / %zu bytes, got %zu / %zu\n",
           V_SLH_KEYGEN_RNG_CALLS, V_SLH_KEYGEN_RNG_BYTES, g_rng_calls, g_rng_bytes);
    return false;
  }
  printf("PASS: SLH-DSA-SHA2-256s keygen reads %zu bytes from the RNG hook in %zu call\n", g_rng_bytes, g_rng_calls);
  return true;
}

int main()
{
  printf("Frozen against liboqs 0.15.0 AND 0.16.0 — identical on both (current pin 5a1a854b).\n"
         "A failure here means a dependency change moved a derivation that user funds depend on.\n\n");
  bool ok = true;
  ok &= test_slh_keygen_rng_reads();   // first: see its comment
  ok &= test_raw_seed_vector();
  ok &= test_account_vector();
  ok &= test_auth_vector();
  ok &= test_output_vector();
  printf("\nRESULT: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
