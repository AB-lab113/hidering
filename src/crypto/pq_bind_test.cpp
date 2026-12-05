// HIDERING Phase 5 (HFv16) — standalone smoke test for the post-quantum BINDING primitives
// that authorise a transparent BQ spend, in their SPEC 2e form:
//   * pqc_compute_auth_commit(): the address-level commitment to the two authorisation keys
//     (ML-DSA-87 and SLH-DSA-SHA2-256s, spec 2f), with the type inside the preimage so two types
//     can never collide on one commitment, and swapping EITHER key changes it,
//   * pqc_compute_auth_blind(): the per-output blinding factor, a ONE-WAY image of the KEM
//     shared secret — this is what stops a single revealed auth key from unmasking every
//     output ever sent to that subaddress (spec 2e §2.4),
//   * pqc_compute_bind_tag_v2(): the tag published at output creation is a pure function of
//     (auth_type, P', auth_commit, auth_blind), so the validator recomputes exactly what the
//     creator published — and substituting another authorisation key yields a different tag,
//   * the authorisation keys actually sign/verify (the (d) and (d') checks of check_tx_inputs).
//
// pqc_keygen_output_dsa (the pre-2e per-output key, derived from the shared secret alone —
// CRIT-3) is no longer used by consensus. Its determinism is still exercised below because
// pq_vector_test pins it as a liboqs-drift canary; see spec 2e §5.4.
//
// Built ad-hoc like pqc_test.cpp, linked against the already-compiled cncrypto objects + liboqs.
#include <cstdio>
#include <cstring>
#include "crypto/crypto.h"
#include "crypto/pqc.h"

using namespace crypto;
using namespace crypto::pqc;

static pq_slh_keys make_slh(uint8_t seed)
{
  uint8_t root[32];
  for (size_t i = 0; i < sizeof(root); ++i) root[i] = (uint8_t)(seed * 3 + i);
  pq_slh_keys k{};
  if (!pqc_slh_keygen_subaddress(root, sizeof(root), 0, 0, k)) printf("FAIL: slh keygen\n");
  return k;
}

static kyber_shared_secret make_ss(uint8_t seed)
{
  kyber_shared_secret ss;
  for (size_t i = 0; i < sizeof(ss.ss); ++i) ss.ss[i] = (uint8_t)(seed + i);
  return ss;
}

static bool test_output_dsa_deterministic()
{
  kyber_shared_secret ss = make_ss(7);
  pq_public_key pk1, pk2, pk_other; pq_secret_key sk1, sk2, sk_other;
  if (!pqc_keygen_output_dsa(ss, 3, pk1, sk1)) { printf("FAIL: keygen_output_dsa #1\n"); return false; }
  if (!pqc_keygen_output_dsa(ss, 3, pk2, sk2)) { printf("FAIL: keygen_output_dsa #2\n"); return false; }
  if (memcmp(pk1.dilithium_pk, pk2.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES) != 0) { printf("FAIL: same (ss,idx) gave different pk\n"); return false; }
  // a different output index must give a different key (per-output binding)
  if (!pqc_keygen_output_dsa(ss, 4, pk_other, sk_other)) { printf("FAIL: keygen_output_dsa #3\n"); return false; }
  if (memcmp(pk1.dilithium_pk, pk_other.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES) == 0) { printf("FAIL: distinct index gave identical pk\n"); return false; }
  printf("PASS: per-output ML-DSA-87 key is deterministic in (ss,index) and index-separated\n");
  return true;
}

static bool test_bind_tag_matches_and_detects_tamper()
{
  kyber_shared_secret ss = make_ss(42);
  pq_public_key pk; pq_secret_key sk;
  if (!pqc_keygen_output_dsa(ss, 1, pk, sk)) { printf("FAIL: keygen\n"); return false; }

  crypto::public_key out_key;
  for (size_t i = 0; i < sizeof(out_key); ++i) ((uint8_t*)&out_key)[i] = (uint8_t)(0xA0 + i);

  // Spec 2e/2f: the creator commits to the two address-level keys, blinded per output.
  const pq_slh_keys slh = make_slh(1);
  const uint8_t T = PQ_AUTH_TYPE_MLDSA87_SLHDSA256S;
  uint8_t commit[32], blind[32];
  if (!pqc_compute_auth_commit(T, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, commit))
  { printf("FAIL: auth commit\n"); return false; }
  if (!pqc_compute_auth_blind(ss, 1, blind)) { printf("FAIL: auth blind\n"); return false; }

  // creator side (cryptonote_tx_utils.cpp) vs validator side (blockchain.cpp): same inputs → same tag
  uint8_t tag_creator[32], tag_validator[32];
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), commit, blind, tag_creator);
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), commit, blind, tag_validator);
  if (memcmp(tag_creator, tag_validator, 32) != 0) { printf("FAIL: bind tag not reproducible\n"); return false; }

  // The blind must actually bind: the same key and output key under another output index is a
  // different tag. Without that, two outputs to one subaddress would share a tag.
  uint8_t blind_other[32], tag_other_idx[32];
  if (!pqc_compute_auth_blind(ss, 2, blind_other)) { printf("FAIL: auth blind #2\n"); return false; }
  if (memcmp(blind, blind_other, 32) == 0) { printf("FAIL: blind ignores the output index\n"); return false; }
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), commit, blind_other, tag_other_idx);
  if (memcmp(tag_creator, tag_other_idx, 32) == 0) { printf("FAIL: bind tag ignores the blind\n"); return false; }

  // Only the hybrid type exists: any other type, including the retired 0x01 / 0x02, and any
  // other key length are refused outright rather than hashed into some other commitment.
  uint8_t junk[32];
  const uint8_t refused_types[] = {0x00, 0x01, 0x02, 0x04, 0x7E, 0xFF};
  for (uint8_t t : refused_types)
    if (pqc_compute_auth_commit(t, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, junk))
    { printf("FAIL: auth commit accepted type 0x%02x\n", (unsigned)t); return false; }
  if (pqc_compute_auth_commit(T, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES - 1, slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, junk)
      || pqc_compute_auth_commit(T, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES + 1, junk)
      || pqc_compute_auth_commit(T, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, nullptr, SLH_DSA_256S_PUBLIC_KEY_BYTES, junk))
  { printf("FAIL: auth commit accepted a wrong key length or a missing key\n"); return false; }

  // an attacker substituting their own ML-DSA key — OR only their own SLH-DSA key — yields a
  // DIFFERENT commitment, hence a different tag → validator check (c) rejects. Both halves are
  // bound: neither scheme alone can be swapped out from under the address.
  pq_public_key pk_attacker; pq_secret_key sk_attacker;
  pqc_keygen(pk_attacker, sk_attacker);
  const pq_slh_keys slh_attacker = make_slh(2);
  uint8_t c_mldsa[32], c_slh[32], t_mldsa[32], t_slh[32];
  pqc_compute_auth_commit(T, pk_attacker.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, c_mldsa);
  pqc_compute_auth_commit(T, pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh_attacker.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, c_slh);
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), c_mldsa, blind, t_mldsa);
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), c_slh, blind, t_slh);
  if (memcmp(tag_creator, t_mldsa, 32) == 0) { printf("FAIL: substituted ML-DSA key produced same bind tag\n"); return false; }
  if (memcmp(tag_creator, t_slh, 32) == 0) { printf("FAIL: substituted SLH-DSA key produced same bind tag\n"); return false; }
  printf("PASS: bind tag reproducible by validator; substituting either key changes the tag; other types refused\n");
  return true;
}

static bool test_output_dsa_signs()
{
  kyber_shared_secret ss = make_ss(99);
  pq_public_key pk; pq_secret_key sk;
  if (!pqc_keygen_output_dsa(ss, 2, pk, sk)) { printf("FAIL: keygen\n"); return false; }
  crypto::hash msg; for (size_t i = 0; i < sizeof(msg); ++i) ((uint8_t*)&msg)[i] = (uint8_t)(i*7+1);
  uint8_t sig[ML_DSA_87_SIGNATURE_BYTES];
  if (!pqc_mldsa87_sign((const uint8_t*)&msg, sizeof(msg), sk.dilithium_sk, ML_DSA_87_SECRET_KEY_BYTES, sig))
  { printf("FAIL: pqc_mldsa87_sign\n"); return false; }
  if (!pqc_mldsa87_verify((const uint8_t*)&msg, sizeof(msg), pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, sig, sizeof(sig)))
  { printf("FAIL: pqc_mldsa87_verify (good sig)\n"); return false; }
  if (pqc_mldsa87_verify((const uint8_t*)&msg, sizeof(msg), pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, sig, sizeof(sig) - 1))
  { printf("FAIL: truncated sig length accepted\n"); return false; }
  sig[0] ^= 0xFF;
  if (pqc_mldsa87_verify((const uint8_t*)&msg, sizeof(msg), pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES, sig, sizeof(sig)))
  { printf("FAIL: tampered sig verified\n"); return false; }
  printf("PASS: ML-DSA-87 key signs and verifies the prefix hash (check d)\n");
  return true;
}

static bool test_slh_signs()
{
  const pq_slh_keys k = make_slh(9);
  crypto::hash msg; for (size_t i = 0; i < sizeof(msg); ++i) ((uint8_t*)&msg)[i] = (uint8_t)(i*5+3);
  static uint8_t sig[SLH_DSA_256S_SIGNATURE_BYTES];
  if (!pqc_slh256s_sign((const uint8_t*)&msg, sizeof(msg), k.slh_sk, SLH_DSA_256S_SECRET_KEY_BYTES, sig))
  { printf("FAIL: pqc_slh256s_sign\n"); return false; }
  if (!pqc_slh256s_verify((const uint8_t*)&msg, sizeof(msg), k.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, sig, sizeof(sig)))
  { printf("FAIL: pqc_slh256s_verify (good sig)\n"); return false; }
  crypto::hash other = msg; ((uint8_t*)&other)[0] ^= 1;
  if (pqc_slh256s_verify((const uint8_t*)&other, sizeof(other), k.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, sig, sizeof(sig)))
  { printf("FAIL: SLH sig verified another message\n"); return false; }
  if (pqc_slh256s_verify((const uint8_t*)&msg, sizeof(msg), k.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, sig, sizeof(sig) - 1))
  { printf("FAIL: truncated SLH sig length accepted\n"); return false; }
  sig[SLH_DSA_256S_SIGNATURE_BYTES / 2] ^= 0x01;
  if (pqc_slh256s_verify((const uint8_t*)&msg, sizeof(msg), k.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, sig, sizeof(sig)))
  { printf("FAIL: tampered SLH sig verified\n"); return false; }
  // A wrong-length secret key is refused before liboqs sees it.
  if (pqc_slh256s_sign((const uint8_t*)&msg, sizeof(msg), k.slh_sk, SLH_DSA_256S_SECRET_KEY_BYTES - 1, sig))
  { printf("FAIL: SLH sign accepted a short secret key\n"); return false; }
  printf("PASS: SLH-DSA-SHA2-256s key signs and verifies the prefix hash (check d')\n");
  return true;
}

int main()
{
  bool ok = true;
  ok &= test_output_dsa_deterministic();
  ok &= test_bind_tag_matches_and_detects_tamper();
  ok &= test_output_dsa_signs();
  ok &= test_slh_signs();
  printf("\nRESULT: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
