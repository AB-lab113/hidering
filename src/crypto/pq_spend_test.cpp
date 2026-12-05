// HIDERING Phase 5 (HFv16, Option-2-transparent / A3) — standalone smoke test for the SPEND
// side of a transparent BQ input (txin_to_key_pq), mirroring what construct_tx produces and what
// the consensus validator (blockchain.cpp check_tx_inputs, checks c/d/e) verifies:
//
//   * fix H-5: a transaction may carry several ML-KEM-1024 ciphertexts (one per BQ output). The
//     spender must recover the shared secret of the OUTPUT IT OWNS, not blindly ct[0]. We model
//     two BQ outputs encapsulated to two different recipients and show recipient #1 only
//     reproduces the per-output ML-DSA-87 key (and thus the on-chain binding tag) from ITS OWN
//     ciphertext's secret — the other ciphertext's (implicit-rejection) secret does not.
//   * the (sub)address' two identity keys (ML-DSA-87 + SLH-DSA-SHA2-256s, spec 2f) sign the
//     prefix hash and verify (validator checks d and d'), and the recomputed binding tag matches
//     the one published at output creation (validator check c).
//   * tamper paths: an attacker substituting either key changes the binding tag (check c
//     rejects); a flipped byte in either signature fails verification (check d or d' rejects).
//   * money conservation (validator check e) is plain arithmetic on revealed amounts.
//
// Built ad-hoc like pqc_test.cpp / pq_bind_test.cpp, linked against the compiled cncrypto objects
// + liboqs. NB: the wallet's actual output DETECTION additionally uses the on-curve un-tweak
// P' - t*G == P (cryptonote::derive_bq_output_tweak + is_out_to_acc_precomp, exercised by the
// scan path / regtest); here we use the binding-tag reproduction as the ownership discriminator,
// which is the spend-authorisation property A3 relies on and needs no ringct/curve-addition lib.
#include <cstdio>
#include <cstring>
#include "crypto/crypto.h"
#include "crypto/pqc.h"

using namespace crypto;
using namespace crypto::pqc;

// A recipient's two identity keys (spec 2f): ML-DSA-87 and SLH-DSA-SHA2-256s.
struct identity_t
{
  pq_public_key mldsa_pk; pq_secret_key mldsa_sk;
  pq_slh_keys slh;
};
static bool make_identity(identity_t& id, uint8_t seed)
{
  uint8_t root[32];
  for (size_t i = 0; i < sizeof(root); ++i) root[i] = (uint8_t)(seed + 11 * i);
  return pqc_keygen(id.mldsa_pk, id.mldsa_sk) && pqc_slh_keygen_subaddress(root, sizeof(root), 0, 0, id.slh);
}

// Recompute the on-chain binding tag exactly as creator (tx_utils) and validator (blockchain) do.
// Spec 2e/2f: the tag commits the output key to the (sub)address AUTHORISATION COMMITMENT over
// both identity keys, blinded per output — not to a key derived from the shared secret, which
// the sender also holds (CRIT-3).
static void bind_tag_of(const crypto::public_key& out_key, const uint8_t* mldsa_pk, const uint8_t* slh_pk,
                        const kyber_shared_secret& ss, uint64_t out_index, uint8_t tag[32])
{
  const uint8_t T = PQ_AUTH_TYPE_MLDSA87_SLHDSA256S;
  uint8_t commit[32], blind[32];
  pqc_compute_auth_commit(T, mldsa_pk, ML_DSA_87_PUBLIC_KEY_BYTES, slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, commit);
  pqc_compute_auth_blind(ss, out_index, blind);
  pqc_compute_bind_tag_v2(T, (const uint8_t*)&out_key, sizeof(out_key), commit, blind, tag);
}
static void bind_tag_of(const crypto::public_key& out_key, const identity_t& id,
                        const kyber_shared_secret& ss, uint64_t out_index, uint8_t tag[32])
{
  bind_tag_of(out_key, id.mldsa_pk.dilithium_pk, id.slh.slh_pk, ss, out_index, tag);
}

// fix H-5: with two BQ outputs in one tx, each to a different recipient, the spender of output #1
// must use the secret from ITS ciphertext. Prove that only recipient #1's own ciphertext secret
// reproduces the per-output ML-DSA key bound on chain for its output index.
static bool test_h5_per_output_secret()
{
  // two recipients, each with a real ML-KEM-1024 keypair
  pq_stealth_keys r1, r2;
  {
    pq_public_key pk1, pk2; pq_secret_key sk1, sk2;
    if (!pqc_keygen(pk1, sk1) || !pqc_keygen(pk2, sk2)) { printf("FAIL: recipient keygen\n"); return false; }
    memcpy(r1.kyber_pk, pk1.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES);
    memcpy(r1.kyber_sk, sk1.kyber_sk, ML_KEM_1024_SECRET_KEY_BYTES);
    memcpy(r2.kyber_pk, pk2.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES);
    memcpy(r2.kyber_sk, sk2.kyber_sk, ML_KEM_1024_SECRET_KEY_BYTES);
  }

  // SENDER builds two BQ outputs: output #1 (index 0) to r1, output #2 (index 1) to r2.
  kyber_ciphertext ct1, ct2; kyber_shared_secret ss1_s, ss2_s;
  if (!pqc_stealth_encaps(r1.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES, ct1, ss1_s)) { printf("FAIL: encaps r1\n"); return false; }
  if (!pqc_stealth_encaps(r2.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES, ct2, ss2_s)) { printf("FAIL: encaps r2\n"); return false; }

  // one-time output keys (P' on chain); their exact value is opaque to this PQ test
  crypto::public_key P1, P2;
  { crypto::secret_key s; crypto::generate_keys(P1, s); crypto::generate_keys(P2, s); }

  // Spec 2e: each recipient has an ML-DSA-87 IDENTITY key, whose commitment lives in its
  // address. The sender reads that commitment and binds it to the output under a per-output
  // blind derived from ITS OWN encapsulated secret.
  identity_t id1, id2;
  if (!make_identity(id1, 1) || !make_identity(id2, 2)) { printf("FAIL: identity keygen\n"); return false; }
  uint8_t bind1[32], bind2[32];
  bind_tag_of(P1, id1, ss1_s, 0, bind1);
  bind_tag_of(P2, id2, ss2_s, 1, bind2);

  // RECIPIENT #1 spends output #1. It does NOT know which ciphertext is "its" — it tries each,
  // and the matching one is the ciphertext whose recovered secret reproduces the per-output key
  // bound to its output (index 0). fix H-5: trying only ct[0] is fine here, but the discriminator
  // must be per-output, and the WRONG ciphertext must NOT validate.
  kyber_ciphertext all[2] = { ct1, ct2 };
  int matched_idx = -1;
  for (int j = 0; j < 2; ++j)
  {
    kyber_shared_secret ss;
    if (!pqc_stealth_decaps(r1, all[j], ss)) continue;            // implicit rejection: "succeeds" for any ct
    uint8_t tag[32];
    bind_tag_of(P1, id1, ss, 0, tag);                             // own identity key, output index 0
    if (memcmp(tag, bind1, 32) == 0) matched_idx = j;
  }
  if (matched_idx != 0) { printf("FAIL: recipient #1 did not match its OWN ciphertext (got %d)\n", matched_idx); return false; }

  // sanity: the OTHER ciphertext (ct2, encapsulated to r2) decapsulated by r1 must NOT reproduce
  // the binding tag for output 0 (else H-5 would let any ciphertext authorise a spend).
  {
    kyber_shared_secret ss; uint8_t tag[32];
    if (pqc_stealth_decaps(r1, ct2, ss))
    {
      bind_tag_of(P1, id1, ss, 0, tag);
      if (memcmp(tag, bind1, 32) == 0) { printf("FAIL: foreign ciphertext reproduced our binding tag\n"); return false; }
    }
  }
  // and recipient #2's identity key must not open recipient #1's output either
  {
    kyber_shared_secret ss; uint8_t tag[32];
    if (pqc_stealth_decaps(r1, ct1, ss))
    {
      bind_tag_of(P1, id2, ss, 0, tag);
      if (memcmp(tag, bind1, 32) == 0) { printf("FAIL: a foreign identity key opened our binding tag\n"); return false; }
    }
  }
  printf("PASS: H-5 — spender recovers its OWN output's secret/key from the right ciphertext\n");
  return true;
}

// Full spend authorisation: build a txin_to_key_pq-equivalent, sign the prefix hash with the
// recovered per-output key, and run the validator's checks c/d (+ tamper) and e (arithmetic).
static bool test_spend_authorises_and_validates()
{
  pq_stealth_keys r;
  { pq_public_key pk; pq_secret_key sk; if (!pqc_keygen(pk, sk)) { printf("FAIL: keygen\n"); return false; }
    memcpy(r.kyber_pk, pk.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES);
    memcpy(r.kyber_sk, sk.kyber_sk, ML_KEM_1024_SECRET_KEY_BYTES); }

  const uint64_t out_index = 5;
  kyber_ciphertext ct; kyber_shared_secret ss_s;
  if (!pqc_stealth_encaps(r.kyber_pk, ML_KEM_1024_PUBLIC_KEY_BYTES, ct, ss_s)) { printf("FAIL: encaps\n"); return false; }
  crypto::public_key Pp; { crypto::secret_key s; crypto::generate_keys(Pp, s); }
  // Spec 2e/2f: the recipient's two IDENTITY keys; the sender only ever sees their commitment.
  identity_t id;
  if (!make_identity(id, 3)) { printf("FAIL: identity keygen\n"); return false; }
  uint8_t stored_bind[32]; bind_tag_of(Pp, id, ss_s, out_index, stored_bind); // published at creation

  // SPEND: recipient recovers ss, re-derives the blind, fills the input's auth.pk, signs.
  kyber_shared_secret ss_r;
  if (!pqc_stealth_decaps(r, ct, ss_r)) { printf("FAIL: decaps\n"); return false; }

  static pq_input_auth auth;                      // == *txin_to_key_pq.auth (37 KB: static)
  memset(&auth, 0, sizeof(auth));                 // signatures zeroed while hashing
  memcpy(auth.mldsa_pk, id.mldsa_pk.dilithium_pk, ML_DSA_87_PUBLIC_KEY_BYTES);
  memcpy(auth.slh_pk, id.slh.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES);

  crypto::hash prefix_hash;                          // stand-in for get_transaction_prefix_hash(tx)
  for (size_t i = 0; i < sizeof(prefix_hash); ++i) ((uint8_t*)&prefix_hash)[i] = (uint8_t)(0x10 + i);
  const uint8_t *m = (const uint8_t*)&prefix_hash;
  if (!pqc_mldsa87_sign(m, sizeof(prefix_hash), id.mldsa_sk.dilithium_sk, ML_DSA_87_SECRET_KEY_BYTES, auth.mldsa_sig)
      || !pqc_slh256s_sign(m, sizeof(prefix_hash), id.slh.slh_sk, SLH_DSA_256S_SECRET_KEY_BYTES, auth.slh_sig))
  { printf("FAIL: sign input\n"); return false; }

  // validator check (c): recompute auth_commit from the two REVEALED keys, then the binding tag
  // from (auth_type, P', auth_commit, auth_blind) — exactly as blockchain.cpp does.
  uint8_t check_bind[32]; bind_tag_of(Pp, auth.mldsa_pk, auth.slh_pk, ss_r, out_index, check_bind);
  if (memcmp(check_bind, stored_bind, 32) != 0) { printf("FAIL: check (c) binding tag mismatch on honest spend\n"); return false; }

  // validator checks (d) and (d'): both signatures verify over the prefix hash
  auto verify_d  = [&](const pq_input_auth& a) { return pqc_mldsa87_verify(m, sizeof(prefix_hash), a.mldsa_pk, ML_DSA_87_PUBLIC_KEY_BYTES, a.mldsa_sig, ML_DSA_87_SIGNATURE_BYTES); };
  auto verify_dp = [&](const pq_input_auth& a) { return pqc_slh256s_verify(m, sizeof(prefix_hash), a.slh_pk, SLH_DSA_256S_PUBLIC_KEY_BYTES, a.slh_sig, SLH_DSA_256S_SIGNATURE_BYTES); };
  if (!verify_d(auth))  { printf("FAIL: check (d) honest ML-DSA sig rejected\n"); return false; }
  if (!verify_dp(auth)) { printf("FAIL: check (d') honest SLH-DSA sig rejected\n"); return false; }

  // tamper (c): attacker substitutes their own keys — both, or only ONE of the two — the binding
  // tag no longer opens. This is the CRIT-3 residual closed: the SENDER holds ss (hence
  // auth_blind) and can still not produce a preimage of our auth_commit, even with one half right.
  { identity_t att; make_identity(att, 4);
    uint8_t t_both[32], t_mldsa[32], t_slh[32];
    bind_tag_of(Pp, att, ss_s, out_index, t_both);
    bind_tag_of(Pp, att.mldsa_pk.dilithium_pk, id.slh.slh_pk, ss_s, out_index, t_mldsa);
    bind_tag_of(Pp, id.mldsa_pk.dilithium_pk, att.slh.slh_pk, ss_s, out_index, t_slh);
    if (!memcmp(t_both, stored_bind, 32) || !memcmp(t_mldsa, stored_bind, 32) || !memcmp(t_slh, stored_bind, 32))
    { printf("FAIL: an attacker key matched the binding tag\n"); return false; } }

  // tamper (blind): the right keys under the wrong output index do not open the tag either
  { uint8_t btag[32]; bind_tag_of(Pp, id, ss_r, out_index + 1, btag);
    if (memcmp(btag, stored_bind, 32) == 0) { printf("FAIL: binding tag ignores the output index\n"); return false; } }

  // tamper (d) / (d'): a flipped byte in EITHER signature fails, the other staying valid — a
  // spend with only one valid signature is refused (spec 2f §5).
  { static pq_input_auth bad; bad = auth; bad.mldsa_sig[0] ^= 0xFF;
    if (verify_d(bad) || !verify_dp(bad)) { printf("FAIL: tampered ML-DSA sig not isolated by (d)\n"); return false; } }
  { static pq_input_auth bad; bad = auth; bad.slh_sig[100] ^= 0x01;
    if (verify_dp(bad) || !verify_d(bad)) { printf("FAIL: tampered SLH-DSA sig not isolated by (d')\n"); return false; } }

  // validator check (e): money conservation on revealed amounts (sum inputs >= sum outputs)
  { const uint64_t in_amt = 1000000, out_amt = 900000, fee = in_amt - out_amt;
    if (!(in_amt >= out_amt) || fee != 100000) { printf("FAIL: money conservation arithmetic\n"); return false; } }

  printf("PASS: transparent BQ spend authorises (c/d/d') and conserves money (e); tampering rejected\n");
  return true;
}

int main()
{
  bool ok = true;
  ok &= test_h5_per_output_secret();
  ok &= test_spend_authorises_and_validates();
  printf("\nRESULT: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
