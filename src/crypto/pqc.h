// Copyright (c) 2026, The Hidering Project
//
// Phase 5 — Post-Quantum Cryptography key types and operations.
//
// HIDERING's Phase 5 additive hard fork (HFv16, scheduled at HF_HEIGHT_PQ) layers
// NIST-standardised post-quantum primitives on top of the existing CLSAG/Ed25519
// ring-signature machinery (which is left untouched):
//
//   * ML-DSA-87   (FIPS 204, formerly CRYSTALS-Dilithium5, NIST level 5) and
//     SLH-DSA-SHA2-256s (FIPS 205, formerly SPHINCS+, NIST level 5) — together, the
//     post-quantum authorisation of a transparent BQ spend (spec 2f: both must verify).
//   * ML-KEM-1024 (FIPS 203, formerly CRYSTALS-Kyber1024,  NIST level 5) — key
//     encapsulation, mixed into the classical ECDH derivation for the new BQ... addresses.
//
// PQ-4 (3 Dec 2026): raised from ML-DSA-65 / ML-KEM-768 (NIST level 3) to the highest
// standardised level, the one CNSA 2.0 requires, after Anthropic's 30 Nov 2026 theoretical
// quantum result on the module-lattice problems behind both standards (no practical effect on
// standardised sizes). Nothing was activated before: HFv16 has never been live.
// PQ-4 step 2 (5 Dec 2026, spec 2f): the spend authorisation became hybrid, ML-DSA-87 AND
// SLH-DSA-SHA2-256s, so that it no longer rests on the lattice assumption alone.
//
// NB: struct members and wallet-file KV keys keep the historical "dilithium"/"kyber"
// naming (dilithium_pk, kyber_sk, "pq_dilithium", "pq_keys", ...). The algorithms behind
// them are the final FIPS standards, NOT the Round-3 submissions (which are
// wire-incompatible: ML-DSA sk/sig sizes differ, and ML-KEM's shared-secret derivation
// changed even though the ML-KEM sizes match Kyber's).
//
// Backed by the Open Quantum Safe library (liboqs 0.16.0, imported `oqs` target).
// Key/signature/ciphertext sizes below are the fixed liboqs sizes for these
// algorithms and are asserted against the runtime liboqs values in pqc.cpp.

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

namespace crypto
{
namespace pqc
{
  // Fixed liboqs primitive sizes (bytes).
  constexpr size_t ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
  constexpr size_t ML_DSA_87_SECRET_KEY_BYTES = 4896;
  constexpr size_t ML_DSA_87_SIGNATURE_BYTES  = 4627;
  constexpr size_t ML_KEM_1024_PUBLIC_KEY_BYTES   = 1568;
  constexpr size_t ML_KEM_1024_SECRET_KEY_BYTES   = 3168;
  constexpr size_t ML_KEM_1024_CIPHERTEXT_BYTES   = 1568;
  constexpr size_t ML_KEM_1024_SHARED_SECRET_BYTES = 32;
  // Seed length for ML-KEM-1024's derandomised keygen (FIPS 203: d||z, 32+32 bytes).
  constexpr size_t ML_KEM_1024_KEYPAIR_SEED_BYTES = 64;
  // Seed length (ξ) ML-DSA-87 keygen consumes from the RNG (FIPS 204: 32 bytes).
  constexpr size_t ML_DSA_87_KEYGEN_SEED_BYTES = 32;
  // PQ-4 step 2 (spec 2f) — SLH-DSA-SHA2-256s (FIPS 205, NIST level 5, "pure" variant,
  // OQS_SIG_alg_slh_dsa_pure_sha2_256s). Hash-based: its security rests on SHA-2 alone, so it
  // does not share ML-DSA's lattice assumption. That is the point of pairing the two.
  constexpr size_t SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
  constexpr size_t SLH_DSA_256S_SECRET_KEY_BYTES = 128;
  constexpr size_t SLH_DSA_256S_SIGNATURE_BYTES  = 29792;
  // What SLH-DSA-SHA2-256s keygen reads from the RNG: SK.seed || SK.prf || PK.seed (FIPS 205
  // §10.1, 3 x 32 bytes), in ONE call in liboqs 0.16.0 — measured, and pinned by pq_vector_test.
  constexpr size_t SLH_DSA_256S_KEYGEN_SEED_BYTES = 96;

  // PQ-4: sizes of the level-3 keys (ML-KEM-768 / ML-DSA-65) written by builds before
  // 3 December 2026. Used ONLY to read an old .keys file: its secrets are decrypted by
  // position in one key stream, so the bytes the old blobs took there must be skipped
  // before the post-quantum root can be decrypted. Never used to build anything.
  constexpr size_t LEGACY_ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
  constexpr size_t LEGACY_ML_KEM_768_SECRET_KEY_BYTES = 2400;
  constexpr size_t LEGACY_ML_DSA_65_PUBLIC_KEY_BYTES  = 1952;
  constexpr size_t LEGACY_ML_DSA_65_SECRET_KEY_BYTES  = 4032;

  // A combined post-quantum public key: a ML-DSA-87 verification key (for the
  // external signature) plus a ML-KEM-1024 encapsulation key (for KEM-based address
  // derivation). The pair travels together with the new BQ... address format.
  struct pq_public_key
  {
    uint8_t dilithium_pk[ML_DSA_87_PUBLIC_KEY_BYTES];
    uint8_t kyber_pk[ML_KEM_1024_PUBLIC_KEY_BYTES];
  };

  // The matching combined secret key (ML-DSA-87 signing key + ML-KEM-1024 decaps key).
  struct pq_secret_key
  {
    uint8_t dilithium_sk[ML_DSA_87_SECRET_KEY_BYTES];
    uint8_t kyber_sk[ML_KEM_1024_SECRET_KEY_BYTES];
  };

  // A ML-DSA-87 signature. ML-DSA signatures are fixed length, but pqc_sign
  // reports the produced length explicitly for forward-compatibility.
  struct pq_signature
  {
    uint8_t sig[ML_DSA_87_SIGNATURE_BYTES];
  };

  // A ML-KEM-1024 KEM ciphertext (the encapsulation sent to the key holder).
  struct kyber_ciphertext
  {
    uint8_t ct[ML_KEM_1024_CIPHERTEXT_BYTES];
  };

  // A ML-KEM-1024 shared secret (derived identically by both encaps and decaps).
  struct kyber_shared_secret
  {
    uint8_t ss[ML_KEM_1024_SHARED_SECRET_BYTES];
  };

  // PQ-4 step 2 (spec 2f §3.2) — the SLH-DSA-SHA2-256s keypair of a BQ (sub)address. Never
  // stored: derived from the PQ root on demand (pqc_slh_keygen_subaddress), for every index
  // including (0,0), and wiped after use.
  struct pq_slh_keys
  {
    uint8_t slh_pk[SLH_DSA_256S_PUBLIC_KEY_BYTES];
    uint8_t slh_sk[SLH_DSA_256S_SECRET_KEY_BYTES];
  };

  // PQ-4 step 2 (spec 2f §4) — the body of a type-0x03 authorisation carried by a transparent
  // BQ input, after auth_blind: the (sub)address' two identity public keys and their two
  // signatures over the same message. Fields are in wire order and are all byte arrays, so the
  // struct has no padding and IS the wire encoding (static_assert below).
  struct pq_input_auth
  {
    uint8_t mldsa_pk[ML_DSA_87_PUBLIC_KEY_BYTES];
    uint8_t mldsa_sig[ML_DSA_87_SIGNATURE_BYTES];
    uint8_t slh_pk[SLH_DSA_256S_PUBLIC_KEY_BYTES];
    uint8_t slh_sig[SLH_DSA_256S_SIGNATURE_BYTES];
  };
  constexpr size_t PQ_INPUT_AUTH_BYTES = ML_DSA_87_PUBLIC_KEY_BYTES + ML_DSA_87_SIGNATURE_BYTES
                                       + SLH_DSA_256S_PUBLIC_KEY_BYTES + SLH_DSA_256S_SIGNATURE_BYTES;
  static_assert(sizeof(pq_input_auth) == PQ_INPUT_AUTH_BYTES, "pq_input_auth must have no padding");
  static_assert(PQ_INPUT_AUTH_BYTES == 37075, "type-0x03 authorisation body changed size");

  // The 37 KB body above, held on the HEAP with value semantics. Held inline, it would size
  // every cryptonote::txin_v — boost::variant reserves its largest alternative — so every input
  // of every transaction in memory, classic inputs and coinbase included, would take ~37 KB
  // instead of a few dozen bytes (7.4 KB per input already with the 7 KB body of step 1). A
  // mining-pool wallet keeps the prefix of every transaction it received: thousands of them.
  // The wire and file encodings are unchanged (they serialise the body itself, see
  // txin_to_key_pq). Copies are deep; a moved-from box reads as zeros and reallocates on write.
  class pq_input_auth_box
  {
  public:
    pq_input_auth_box() : p_(new pq_input_auth()) {}                 // value-initialised: zeros
    pq_input_auth_box(const pq_input_auth_box &o) : p_(new pq_input_auth(o.get())) {}
    pq_input_auth_box(pq_input_auth_box &&o) noexcept : p_(std::move(o.p_)) {}
    pq_input_auth_box &operator=(const pq_input_auth_box &o) { if (this != &o) mut() = o.get(); return *this; }
    pq_input_auth_box &operator=(pq_input_auth_box &&o) noexcept { p_.swap(o.p_); return *this; }

    pq_input_auth *operator->() { return &mut(); }
    const pq_input_auth *operator->() const { return &get(); }
    pq_input_auth &operator*() { return mut(); }
    const pq_input_auth &operator*() const { return get(); }

  private:
    pq_input_auth &mut() { if (!p_) p_.reset(new pq_input_auth()); return *p_; }
    const pq_input_auth &get() const { static const pq_input_auth zero{}; return p_ ? *p_ : zero; }
    std::unique_ptr<pq_input_auth> p_;
  };

  // Generate a fresh post-quantum keypair (ML-DSA-87 + ML-KEM-1024).
  // Returns false if liboqs lacks either algorithm or a primitive fails.
  bool pqc_keygen(pq_public_key &pk, pq_secret_key &sk);

  // Phase 5 (HFv16, audit M-4) — DETERMINISTIC keygen from a wallet seed.
  //
  // Derives the ML-DSA-87 + ML-KEM-1024 keypair deterministically from `seed`
  // (the wallet spend secret key), so a restore-from-mnemonic regenerates the
  // exact same BQ... keys instead of fresh random ones — fixing the M-4 loss of
  // BQ funds on seed restore. `seed`/`seed_len` is hashed with domain-separated
  // SHAKE256 into per-algorithm sub-seeds: ML-KEM-1024 uses its derandomised
  // keygen (OQS_KEM_keypair_derand, 64-byte seed); ML-DSA-87 has no derandomised
  // keygen API, so OQS_SIG_keypair is driven by a deterministic SHAKE256 RNG
  // installed over liboqs' process-global randombytes hook for the duration of
  // the call (serialised by an internal mutex, default RNG restored on exit).
  // Returns false on any liboqs failure or if seed_len == 0.
  bool pqc_keygen_from_seed(const uint8_t *seed, size_t seed_len,
                            pq_public_key &pk, pq_secret_key &sk);

  // Sign `msg` (length `msg_len`) with the ML-DSA-87 secret key. On success
  // fills `sig` and sets `sig_len` to the produced signature length. Returns false
  // on failure (`sig_len` is set to 0).
  bool pqc_sign(const pq_secret_key &sk, const uint8_t *msg, size_t msg_len,
                pq_signature &sig, size_t &sig_len);

  // Verify a ML-DSA-87 signature of `msg` against the public key.
  // Returns true iff the signature is valid.
  bool pqc_verify(const pq_public_key &pk, const uint8_t *msg, size_t msg_len,
                  const pq_signature &sig, size_t sig_len);

  // ML-KEM-1024 encapsulation: against the recipient's public key, produce a
  // ciphertext and the sender-side shared secret.
  bool pqc_kem_encaps(const pq_public_key &pk, kyber_ciphertext &ct,
                      kyber_shared_secret &ss);

  // ML-KEM-1024 decapsulation: from the ciphertext and the recipient secret key,
  // recover the receiver-side shared secret (matches the sender's on success).
  bool pqc_kem_decaps(const pq_secret_key &sk, const kyber_ciphertext &ct,
                      kyber_shared_secret &ss);

  // Phase 5 (HFv16) — transaction-level ML-DSA-87 signature.
  //
  // The self-contained signature carried in a transaction's `extra` field: the
  // ML-DSA-87 verification key plus the signature over the tx prefix hash. Both
  // are fixed-length, so the on-wire layout (tag + pk + sig) is a simple blob and
  // a verifier needs nothing beyond the transaction itself to check it.
  struct pq_tx_sig
  {
    uint8_t pk[ML_DSA_87_PUBLIC_KEY_BYTES];
    uint8_t sig[ML_DSA_87_SIGNATURE_BYTES];
  };

  // Sign a transaction prefix hash with a raw ML-DSA-87 secret key, filling the
  // public key + signature into `out_sig`. `sk`/`sk_len` is the raw ML-DSA-87
  // signing key (sk_len must equal ML_DSA_87_SECRET_KEY_BYTES); the matching
  // public key must be supplied separately by the caller (out_sig.pk is filled
  // from `pk`). Returns false if liboqs lacks the algorithm, a size mismatches,
  // or signing fails.
  bool pqc_tx_sign(const uint8_t *tx_prefix_hash, size_t hash_len,
                   const uint8_t *sk, size_t sk_len,
                   const uint8_t *pk, size_t pk_len,
                   pq_tx_sig &out_sig);

  // Verify the ML-DSA-87 signature in `sig` (carrying its own public key) over
  // the given transaction prefix hash. Returns true iff valid.
  bool pqc_tx_verify(const uint8_t *tx_prefix_hash, size_t hash_len,
                     const pq_tx_sig &sig);

  // Phase 5 (HFv16) — ML-KEM-1024 KEM for the new BQ... stealth addresses.
  //
  // A BQ... address publishes a ML-KEM-1024 encapsulation key. The sender encapsulates
  // against it to obtain a shared secret (mixed into the one-time output key) plus a
  // ciphertext (carried in tx.extra under TX_EXTRA_TAG_KYBER_CT). The recipient, who
  // holds the matching decapsulation key, recovers the same shared secret from the
  // ciphertext. This replaces the classical ECDH shared secret for BQ... outputs;
  // standard B... addresses keep the Ed25519 ECDH path untouched.
  struct pq_stealth_keys
  {
    uint8_t kyber_pk[ML_KEM_1024_PUBLIC_KEY_BYTES];
    uint8_t kyber_sk[ML_KEM_1024_SECRET_KEY_BYTES];
  };

  // Phase 5 (HFv16, audit C-1) — the account's PERSISTENT ML-DSA-87 signing keypair.
  // The external tx signature (pq_tx_sig) must be produced by a stable per-account key,
  // not a throwaway generated per transaction: only a persistent key carries authority
  // that survives a quantum break of the Ed25519 ring (the entire point of Phase 5).
  // Held in account_keys (encrypted at rest like the Ed25519 secrets) and used by
  // construct_tx to sign the tx prefix hash.
  struct pq_dilithium_keys
  {
    uint8_t dilithium_pk[ML_DSA_87_PUBLIC_KEY_BYTES];
    uint8_t dilithium_sk[ML_DSA_87_SECRET_KEY_BYTES];
  };

  // Sender side: encapsulate against a recipient's raw ML-KEM-1024 public key
  // (`pk_len` must equal ML_KEM_1024_PUBLIC_KEY_BYTES), producing the ciphertext to put
  // on-chain and the sender-side shared secret. Returns false on any size mismatch
  // or liboqs failure.
  bool pqc_stealth_encaps(const uint8_t *recipient_kyber_pk, size_t pk_len,
                          kyber_ciphertext &ct, kyber_shared_secret &ss);

  // Recipient side: decapsulate the on-chain ciphertext with the BQ... address'
  // ML-KEM-1024 keypair, recovering the shared secret (matches the sender's on success).
  bool pqc_stealth_decaps(const pq_stealth_keys &keys, const kyber_ciphertext &ct,
                          kyber_shared_secret &ss);

  // Phase 5 (HFv16, Option-2-transparent / A1) — compute the per-output post-quantum
  // BINDING tag committing a (revealed) BQ output key to its per-output ML-DSA-87 public key:
  //
  //   bind_tag = Keccak( "HRG_PQ_BIND_v1" || real_output_key || dsa_pk )
  //
  // using the Monero-variant Keccak-256 (crypto::cn_fast_hash), so it is consistent with
  // the rest of the codebase's "Keccak". Published at output creation in a
  // TX_EXTRA_TAG_PQ_BIND field and recomputed by the validator at spend time to verify a
  // transparent txin_to_key_pq carries the ML-DSA key that was actually bound to the output.
  // `out_tag` receives 32 bytes. Raw byte pointers keep this header free of cryptonote
  // type dependencies (the caller passes &public_key / dsa pk bytes + their lengths).
  void pqc_compute_bind_tag(const uint8_t *real_output_key, size_t rk_len,
                            const uint8_t *dsa_pk, size_t pk_len,
                            uint8_t out_tag[32]);

  // Phase 5 (HFv16) — derive the PER-OUTPUT ML-DSA-87 keypair for a BQ output,
  // deterministically from that output's KEM shared secret and its index:
  //   sub_seed = SHAKE256("HRG_PQ_OUT_DSA_v1" || ss || index_le8)  (via pqc_keygen_from_seed)
  // Both the sender (at output creation, to build bind_tag) and the receiver (at spend, to
  // sign) reproduce the same keypair from the same (ss, index). Returns false on failure.
  bool pqc_keygen_output_dsa(const kyber_shared_secret &ss, uint64_t output_index,
                             pq_public_key &pk, pq_secret_key &sk);

  // Phase 5 (HFv16, decision 4 / design 2b option B3) — BQ subaddresses.
  //
  // ML-KEM has no additive structure: a subaddress key cannot be obtained by shifting the
  // account key by a scalar, the way Ed25519 subaddresses are. Every BQ subaddress therefore
  // owns its OWN ML-KEM-1024 keypair, derived deterministically so a restore regenerates it:
  //
  //   kem_seed(major, minor) = SHAKE256("HRG_BQ_SUBADDR_KEM_v1" || root || major_le4 || minor_le4)
  //   (pk, sk)               = OQS_KEM_keypair_derand(kem_seed)          (64-byte seed)
  //
  // `root` is the account's PQ root secret (cryptonote::get_pq_root_secret). It is never the
  // view key: a transparent BQ spend is authorised by the ML-KEM shared secret, so a KEM key
  // derived from the view key would hand spend authority to every view-key holder.
  // (0,0) is the primary BQ address and keeps its own derivation — callers route it there.
  bool pqc_kem_keygen_subaddress(const uint8_t *root, size_t root_len,
                                 uint32_t major, uint32_t minor, pq_stealth_keys &out);

  // The 8-byte BLINDED SELECTION TAG carried next to each BQ output's ML-KEM ciphertext.
  //
  // Without it a wallet with N subaddresses must try N decapsulations per ciphertext, because
  // ML-KEM's implicit rejection never says "not for you". The tag lets the recipient find the
  // one subaddress to decapsulate with, at the cost of one hash:
  //
  //   fp(kem_pk)       = Keccak("HRG_BQ_KEMPK_v1" || kem_pk)[0..8)      (static, per subaddress)
  //   pad(d, i)        = Keccak("HRG_BQ_SEL_v1"   || d || i_le8)[0..8)  (fresh, per output)
  //   sel_tag          = fp(kem_pk) XOR pad(d, i)
  //
  // where d is the output's Ed25519 key derivation (r*C for the sender, a*R for the
  // recipient). The recipient computes pad(d, i), XORs it off, and looks fp up in a static
  // table — O(1) in the number of subaddresses. pad is unknown to anyone without d, so to an
  // observer the tag is a one-time-padded fingerprint: uniformly random, and unrelated
  // between two payments to the same subaddress. A bare fp(kem_pk) would be constant per
  // subaddress and link every payment to it — worse than having no subaddresses at all.
  constexpr size_t BQ_SEL_TAG_BYTES = 8;
  struct bq_sel_tag
  {
    uint8_t data[BQ_SEL_TAG_BYTES];
  };

  // ---------------------------------------------------------------------------------------
  // Spec 2e (docs/audit/spec_2e_bq_address_auth_binding.md) — the recipient-held POST-QUANTUM
  // AUTHORISATION FACTOR. This is what closes the residual of CRIT-3: a sender that can also
  // run Shor recovers the output's one-time key x' (check d2 is Ed25519), but it can never
  // produce the identity secret behind the commitment published in the recipient's address.
  //
  // The authorisation is TYPED so a future, unlinkable scheme (design_2d option T3) can be
  // added as a new type without touching the address format — the consensus treats the
  // commitment as opaque and only knows "open it the way this type says".
  enum : uint8_t
  {
    // 0x01 was ML-DSA-65 (NIST level 3), never activated; retired by PQ-4 (3 Dec 2026).
    // 0x02 was ML-DSA-87 alone (PQ-4 step 1), never published; retired by spec 2f (5 Dec 2026).
    // Both are rejected at parse like any other unknown type. Never reuse either value.
    //
    // Hybrid, NIST level 5 (spec 2f): the (sub)address has an ML-DSA-87 key AND an
    // SLH-DSA-SHA2-256s key, the input carries both and BOTH signatures must verify. A break of
    // the lattice assumption alone, or of SHA-2 alone, no longer authorises a spend.
    PQ_AUTH_TYPE_MLDSA87_SLHDSA256S = 0x03,
  };
  // Body size of a typed authorisation, a pure function of the type (the consensus rejects
  // an unknown type at parse rather than skipping it — see the spec, §2.2).
  constexpr size_t PQ_AUTH_BLIND_BYTES = 32;

  // The address-level commitment to the authorisation keys (spec 2f §2):
  //   auth_commit = Keccak("HRG_BQ_ADDR_AUTH_v1" || auth_type || mldsa_pk || slh_pk)
  // auth_type is IN the preimage on purpose: without it a future type could produce the same
  // commitment from different material, and the consensus would accept a key of one type
  // against a commitment written for another. Both keys have fixed lengths for this type, so
  // the concatenation is unambiguous; any other length is refused (returns false).
  bool pqc_compute_auth_commit(uint8_t auth_type,
                               const uint8_t *mldsa_pk, size_t mldsa_pk_len,
                               const uint8_t *slh_pk, size_t slh_pk_len,
                               uint8_t out_commit[32]);

  // The per-output blinding factor of the binding tag:
  //   auth_blind = Keccak("HRG_BQ_BINDBLIND_v1" || ss || output_index_le8)
  // Revealed at spend so the validator can recompute the tag. It is a ONE-WAY image of the
  // KEM shared secret, never ss itself: ss also drives derive_bq_output_tweak, and revealing
  // it would widen the disclosure for nothing. Without a blinding factor, revealing auth_pk
  // once would let anyone recompute auth_commit and then sweep the whole chain for every
  // output ever sent to that subaddress, spent or not — a retroactive break of B3.
  bool pqc_compute_auth_blind(const kyber_shared_secret &ss, uint64_t output_index,
                              uint8_t out_blind[32]);

  // The binding tag published when a BQ output is CREATED (version 2, spec 2e §3.1):
  //   bind_tag = Keccak("HRG_PQ_BIND_v2" || auth_type || P' || auth_commit || auth_blind)
  // The sender can compute all four terms (it reads auth_type/auth_commit from the address and
  // gets auth_blind from its own encapsulation) and none of them yields the identity secret.
  void pqc_compute_bind_tag_v2(uint8_t auth_type, const uint8_t *real_output_key, size_t rk_len,
                               const uint8_t auth_commit[32], const uint8_t auth_blind[32],
                               uint8_t out_tag[32]);

  // The ML-DSA-87 identity keypair of a BQ subaddress:
  //   dsa_seed = SHAKE256("HRG_BQ_SUBADDR_DSA_v1" || root || major_le4 || minor_le4)
  // `root` is cryptonote::get_pq_root_secret — never the view key (it would hand spend
  // authority to every view-key holder) and, since CRIT-4, never the spend key either (Shor
  // on the published spend public key would have handed an adversary every identity key).
  // (0,0) is the primary address and keeps account_keys::pq_dilithium — callers route it there.
  //
  // NB: liboqs still exposes no derandomised keygen for SIG, so this rides the per-thread
  // randombytes hook (audit MOYEN-4) and is therefore sensitive to how many bytes the backend
  // reads. It is a HOT PATH for BQ spends and is pinned in pq_vector_test for that reason.
  bool pqc_dsa_keygen_subaddress(const uint8_t *root, size_t root_len,
                                 uint32_t major, uint32_t minor, pq_dilithium_keys &out);

  // PQ-4 step 2 (spec 2f §3.2) — the SLH-DSA-SHA2-256s identity keypair of a BQ (sub)address:
  //   slh_seed = SHAKE256("HRG_BQ_SUBADDR_SLH_v1" || root || major_le4 || minor_le4)
  // for EVERY index, (0,0) included — nothing is added to the .keys file. Same root as the
  // ML-DSA key (cryptonote::get_pq_root_secret, CRIT-4). Like ML-DSA, liboqs has no
  // derandomised SLH-DSA keygen, so the per-thread randombytes hook (MOYEN-4) drives it; it
  // reads SLH_DSA_256S_KEYGEN_SEED_BYTES and is pinned in pq_vector_test. ~75 ms.
  bool pqc_slh_keygen_subaddress(const uint8_t *root, size_t root_len,
                                 uint32_t major, uint32_t minor, pq_slh_keys &out);

  // Raw ML-DSA-87 and SLH-DSA-SHA2-256s signing and verification of `msg`, with the empty
  // context (FIPS 204/205), as used by the type-0x03 authorisation. Every length is checked
  // against the fixed size of the scheme (false on mismatch). SLH-DSA signing is hedged (it
  // reads 32 bytes of randomness) and takes ~1.2 s; verification ~2 ms.
  bool pqc_mldsa87_sign(const uint8_t *msg, size_t msg_len, const uint8_t *sk, size_t sk_len,
                        uint8_t out_sig[ML_DSA_87_SIGNATURE_BYTES]);
  bool pqc_mldsa87_verify(const uint8_t *msg, size_t msg_len, const uint8_t *pk, size_t pk_len,
                          const uint8_t *sig, size_t sig_len);
  bool pqc_slh256s_sign(const uint8_t *msg, size_t msg_len, const uint8_t *sk, size_t sk_len,
                        uint8_t out_sig[SLH_DSA_256S_SIGNATURE_BYTES]);
  bool pqc_slh256s_verify(const uint8_t *msg, size_t msg_len, const uint8_t *pk, size_t pk_len,
                          const uint8_t *sig, size_t sig_len);

  void pqc_kem_pk_fingerprint(const uint8_t *kem_pk, size_t pk_len, bq_sel_tag &out);
  // derivation_len must be 32 (a crypto::key_derivation); false otherwise.
  bool pqc_sel_pad(const uint8_t *derivation, size_t derivation_len, uint64_t output_index, bq_sel_tag &out);
  // Sender side: sel_tag = fp(kem_pk) XOR pad(derivation, output_index).
  bool pqc_compute_sel_tag(const uint8_t *derivation, size_t derivation_len, uint64_t output_index,
                           const uint8_t *kem_pk, size_t pk_len, bq_sel_tag &out);
  inline bq_sel_tag bq_sel_tag_xor(const bq_sel_tag &a, const bq_sel_tag &b)
  {
    bq_sel_tag r;
    for (size_t n = 0; n < BQ_SEL_TAG_BYTES; ++n)
      r.data[n] = a.data[n] ^ b.data[n];
    return r;
  }
}
}
