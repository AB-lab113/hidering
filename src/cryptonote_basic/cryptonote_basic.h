// Copyright (c) 2014-2024, The Monero Project
// 
// All rights reserved.
// 
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
// 
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
// 
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#pragma once

#include <boost/variant.hpp>
#include <boost/functional/hash/hash.hpp>
#include <boost/optional/optional.hpp>
#include <vector>
#include <array>
#include <cstdint>
#include <cstring>  // memcmp
#include <sstream>
#include <atomic>
#include "serialization/variant.h"
#include "serialization/containers.h"
#include "serialization/binary_archive.h"
#include "serialization/json_archive.h"
#include "serialization/debug_archive.h"
#include "serialization/crypto.h"
#include "serialization/keyvalue_serialization.h" // eepe named serialization
#include "cryptonote_config.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "crypto/pqc.h" // HIDERING Phase 5 (HFv16): txin_to_key_pq carries an ML-DSA-87 pk+sig
#include "misc_language.h"
#include "ringct/rctTypes.h"
#include "device/device.hpp"
#include "cryptonote_basic/fwd.h"

namespace cryptonote
{
  typedef std::vector<crypto::signature> ring_signature;


  /* outputs */

  struct txout_to_script
  {
    std::vector<crypto::public_key> keys;
    std::vector<uint8_t> script;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(keys)
      FIELD(script)
    END_SERIALIZE()
  };

  struct txout_to_scripthash
  {
    crypto::hash hash;
  };

  // outputs <= HF_VERSION_VIEW_TAGS
  struct txout_to_key
  {
    txout_to_key(): key() { }
    txout_to_key(const crypto::public_key &_key) : key(_key) { }
    crypto::public_key key;
  };

  // outputs >= HF_VERSION_VIEW_TAGS
  struct txout_to_tagged_key
  {
    txout_to_tagged_key(): key(), view_tag() { }
    txout_to_tagged_key(const crypto::public_key &_key, const crypto::view_tag &_view_tag) : key(_key), view_tag(_view_tag) { }
    crypto::public_key key;
    crypto::view_tag view_tag; // optimization to reduce scanning time

    BEGIN_SERIALIZE_OBJECT()
      FIELD(key)
      FIELD(view_tag)
    END_SERIALIZE()
  };

  /* inputs */

  struct txin_gen
  {
    size_t height;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(height)
    END_SERIALIZE()
  };

  struct txin_to_script
  {
    crypto::hash prev;
    size_t prevout;
    std::vector<uint8_t> sigset;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(prev)
      VARINT_FIELD(prevout)
      FIELD(sigset)
    END_SERIALIZE()
  };

  struct txin_to_scripthash
  {
    crypto::hash prev;
    size_t prevout;
    txout_to_script script;
    std::vector<uint8_t> sigset;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(prev)
      VARINT_FIELD(prevout)
      FIELD(script)
      FIELD(sigset)
    END_SERIALIZE()
  };

  struct txin_to_key
  {
    uint64_t amount;
    std::vector<uint64_t> key_offsets;
    crypto::key_image k_image;      // double spending protection

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(amount)
      FIELD(key_offsets)
      FIELD(k_image)
    END_SERIALIZE()
  };


  // HIDERING Phase 5 (HFv16, Option-2-transparent / A1) — post-quantum TRANSPARENT input.
  //
  // A BQ... output is spent WITHOUT a ring: the input directly references the spent output
  // (revealing it, hence "transparent" — the opt-in trade-off for real ML-DSA-87 quantum
  // resistance) and carries a per-output ML-DSA-87 verification key + signature over the tx
  // prefix hash. The validator (blockchain.cpp check_tx_inputs) checks the referenced output
  // exists/unspent, the revealed key matches the chain, the on-chain binding tag commits this
  // dsa_pk to that key, the signature verifies, and (CRIT-3) the output's one-time key signs
  // too. There is NO key_image field: double-spend
  // is prevented by a synthetic key image derived from real_output_key (get_pq_input_key_image),
  // recorded in the same spent-key DB. Only ever produced/accepted once hf_version >= HF_VERSION_PQ;
  // classic B... transactions keep using txin_to_key untouched.
  struct txin_to_key_pq
  {
    uint64_t amount;
    uint64_t spent_output_index;        // direct global-output reference (no ring)
    crypto::public_key real_output_key; // P'_i revealed (32 bytes)
    // Blinding factor of the output being spent, revealed so the validator can BIND the
    // declared `amount` to the commitment stored on chain: C == amount*H + mask*G.
    //
    // Without this the spend is uncheckable for value. `amount` is attacker-supplied and
    // nothing else in the transaction constrains it: checks (a)-(d) prove the spender OWNS
    // the referenced output, never what it is WORTH. An owner of a dust BQ output could
    // declare it worth millions and mint the difference. The commitment is the only on-chain
    // record of the value, and it is hiding, so the spender must open it.
    //
    // Revealing the mask leaks nothing the transparent spend does not already publish: the
    // amount is revealed on the wire anyway, and the mask only lets anyone confirm it.
    // Both ways a BQ output can be created are covered: one made by a classic RingCT tx has
    // the ECDH-derived mask the wallet recorded at scan, and one made by a transparent BQ
    // spend is stored with an identity mask (see CRIT-1), for which commit(a, I) is exactly
    // the zeroCommit(a) the daemon stored.
    rct::key mask;
    // audit CRIT-3: an Ed25519 signature by the spent output's ONE-TIME secret key x'
    // (real_output_key = x'*G), over the same message as dsa.sig. The ML-DSA key in `dsa` is
    // derived from the ML-KEM shared secret, which the SENDER of the output also knows — on its
    // own it let the sender spend what it paid. x' needs the recipient's spend key. Validator
    // check (d2). Not quantum-resistant by itself; see the CRIT-3 audit note.
    crypto::signature owner_sig;

    // Spec 2e — the TYPED post-quantum authorisation. It replaces the former per-output
    // ML-DSA-87 key (derived from the KEM shared secret, hence known to the sender: CRIT-3)
    // by the identity keys of the (sub)address the output was paid to, which only the
    // recipient can derive. The type selects a body of FIXED size; an unknown type is
    // rejected at parse, never skipped — a skippable field would be a malleable field.
    //
    //   auth_type = PQ_AUTH_TYPE_MLDSA87_SLHDSA256S (0x03, spec 2f; 0x01 was ML-DSA-65 and 0x02
    //   ML-DSA-87 alone, both retired):
    //     auth_blind(32) || mldsa_pk(2592) || mldsa_sig(4627) || slh_pk(64) || slh_sig(29792)
    //
    // auth_blind is the one-way blinding factor of the binding tag (pqc_compute_auth_blind).
    // Without it, revealing the keys once would let anyone recompute the address commitment and
    // sweep the chain for every output ever sent to that subaddress — see spec 2e §2.4.
    uint8_t auth_type = crypto::pqc::PQ_AUTH_TYPE_MLDSA87_SLHDSA256S;
    crypto::hash auth_blind;
    crypto::pqc::pq_input_auth_box auth; // the 37075-byte body after auth_blind, on the heap

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(amount)
      VARINT_FIELD(spent_output_index)
      FIELD(real_output_key)
      FIELD(mask)
      FIELD(owner_sig)
      VARINT_FIELD(auth_type)
      // Spec 2e §2.2: the body size is a pure function of the type. Refuse anything else here,
      // at the parse boundary, so no later code can be handed a half-understood field.
      if (auth_type != crypto::pqc::PQ_AUTH_TYPE_MLDSA87_SLHDSA256S) return false;
      FIELD(auth_blind)
      // The body is a fixed-size (37075-byte) trivially-copyable POD of byte arrays in wire
      // order; serialise it as a raw blob (no BLOB_SERIALIZER registration needed).
      // The tag() is REQUIRED even for a blob: without it the JSON archive emits the blob
      // as a bare value with no key and no separator, producing invalid JSON
      // (`"real_output_key": "63..e8""6906.."`) in obj_to_json_str — i.e. in the as_json the
      // daemon serves from get_transactions for every transparent BQ spend. Wire-neutral:
      // binary_archive::tag() is a no-op (binary_archive.h), so the consensus encoding is
      // unchanged — pinned by pq_consensus.txin_to_key_pq_json_valid_and_wire_unchanged.
      // Same idiom as MAGIC_FIELD (serialization.h): tag() then serialize_blob().
      ar.tag("auth");
      ar.serialize_blob(&*auth, sizeof(crypto::pqc::pq_input_auth));
      if (!ar.good()) return false;
    END_SERIALIZE()
  };


  typedef boost::variant<txin_gen, txin_to_script, txin_to_scripthash, txin_to_key, txin_to_key_pq> txin_v;

  typedef boost::variant<txout_to_script, txout_to_scripthash, txout_to_key, txout_to_tagged_key> txout_target_v;

  //typedef std::pair<uint64_t, txout> out_t;
  struct tx_out
  {
    uint64_t amount;
    txout_target_v target;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(amount)
      FIELD(target)
    END_SERIALIZE()


  };

  class transaction_prefix
  {

  public:
    // tx information
    size_t   version;
    uint64_t unlock_time;  //number of block (or time), used as a limitation like: spend this tx not early then block/time

    std::vector<txin_v> vin;
    std::vector<tx_out> vout;
    //extra
    std::vector<uint8_t> extra;

    BEGIN_SERIALIZE()
      VARINT_FIELD(version)
      if((version == 0 || CURRENT_TRANSACTION_VERSION < version)) return false;
      VARINT_FIELD(unlock_time)
      FIELD(vin)
      FIELD(vout)
      FIELD(extra)
    END_SERIALIZE()

  public:
    transaction_prefix(){ set_null(); }
    void set_null()
    {
      version = 1;
      unlock_time = 0;
      vin.clear();
      vout.clear();
      extra.clear();
    }
  };

  class transaction: public transaction_prefix
  {
  private:
    // hash cash
    mutable std::atomic<bool> hash_valid;
    mutable std::atomic<bool> prunable_hash_valid;
    mutable std::atomic<bool> blob_size_valid;

  public:
    std::vector<std::vector<crypto::signature> > signatures; //count signatures  always the same as inputs count
    rct::rctSig rct_signatures;

    // hash cash
    mutable crypto::hash hash;
    mutable crypto::hash prunable_hash;
    mutable size_t blob_size;

    bool pruned;

    std::atomic<unsigned int> unprunable_size;
    std::atomic<unsigned int> prefix_size;

    transaction();
    transaction(const transaction &t);
    transaction(transaction &&t);
    transaction &operator=(const transaction &t);
    transaction &operator=(transaction &&t);
    ~transaction() = default;
    void set_null();
    void invalidate_hashes();
    bool is_hash_valid() const { return hash_valid.load(std::memory_order_acquire); }
    void set_hash_valid(bool v) const { hash_valid.store(v,std::memory_order_release); }
    bool is_prunable_hash_valid() const { return prunable_hash_valid.load(std::memory_order_acquire); }
    void set_prunable_hash_valid(bool v) const { prunable_hash_valid.store(v,std::memory_order_release); }
    bool is_blob_size_valid() const { return blob_size_valid.load(std::memory_order_acquire); }
    void set_blob_size_valid(bool v) const { blob_size_valid.store(v,std::memory_order_release); }
    void set_hash(const crypto::hash &h) const { hash = h; set_hash_valid(true); }
    void set_prunable_hash(const crypto::hash &h) const { prunable_hash = h; set_prunable_hash_valid(true); }
    void set_blob_size(size_t sz) const { blob_size = sz; set_blob_size_valid(true); }

    BEGIN_SERIALIZE_OBJECT()
      if (!typename Archive<W>::is_saving())
      {
        set_hash_valid(false);
        set_prunable_hash_valid(false);
        set_blob_size_valid(false);
      }

      const auto start_pos = ar.getpos();

      FIELDS(*static_cast<transaction_prefix *>(this))

      if (std::is_same<Archive<W>, binary_archive<W>>())
        prefix_size = ar.getpos() - start_pos;

      if (version == 1)
      {
        if (std::is_same<Archive<W>, binary_archive<W>>())
          unprunable_size = ar.getpos() - start_pos;

        ar.tag("signatures");
        ar.begin_array();
        PREPARE_CUSTOM_VECTOR_SERIALIZATION(vin.size(), signatures);
        bool signatures_not_expected = signatures.empty();
        if (!signatures_not_expected && vin.size() != signatures.size())
          return false;

        if (!pruned) for (size_t i = 0; i < vin.size(); ++i)
        {
          size_t signature_size = get_signature_size(vin[i]);
          if (signatures_not_expected)
          {
            if (0 == signature_size)
              continue;
            else
              return false;
          }

          PREPARE_CUSTOM_VECTOR_SERIALIZATION(signature_size, signatures[i]);
          if (signature_size != signatures[i].size())
            return false;

          FIELDS(signatures[i]);

          if (vin.size() - i > 1)
            ar.delimit_array();
        }
        ar.end_array();
      }
      else
      {
        ar.tag("rct_signatures");
        if (!vin.empty())
        {
          // HIDERING Phase 5 (HFv16): the RingCT parts of a HYBRID tx (CLSAGs/MGs/pseudoOuts)
          // cover its RING inputs only (structure H2: genRctSimple sees the ring sources, and
          // Blockchain::expand_transaction_2 checks CLSAGs.size() == n_ring). Sizing them on
          // vin.size() truncated every hybrid blob. n_ring == vin.size() for every tx without a
          // txin_to_key_pq, and an all-PQ tx is RCTTypeNull (no prunable part, and the base
          // only carries the type), so the wire format of everything else is unchanged.
          size_t n_ring = 0;
          for (const auto &in: vin)
            if (in.type() != typeid(txin_to_key_pq))
              ++n_ring;
          ar.begin_object();
          bool r = rct_signatures.serialize_rctsig_base(ar, n_ring, vout.size());
          if (!r || !ar.good()) return false;
          ar.end_object();

          if (std::is_same<Archive<W>, binary_archive<W>>())
            unprunable_size = ar.getpos() - start_pos;

          if (!pruned && rct_signatures.type != rct::RCTTypeNull)
          {
            ar.tag("rctsig_prunable");
            ar.begin_object();
            r = rct_signatures.p.serialize_rctsig_prunable(ar, rct_signatures.type, n_ring, vout.size(),
                vin.size() > 0 && vin[0].type() == typeid(txin_to_key) ? boost::get<txin_to_key>(vin[0]).key_offsets.size() - 1 : 0);
            if (!r || !ar.good()) return false;
            ar.end_object();
          }
        }
      }
      if (!typename Archive<W>::is_saving())
        pruned = false;
    END_SERIALIZE()

    template<bool W, template <bool> class Archive>
    bool serialize_base(Archive<W> &ar)
    {
      FIELDS(*static_cast<transaction_prefix *>(this))

      if (version == 1)
      {
      }
      else
      {
        ar.tag("rct_signatures");
        if (!vin.empty())
        {
          // HIDERING: ring inputs only, as in the full serialiser above
          size_t n_ring = 0;
          for (const auto &in: vin)
            if (in.type() != typeid(txin_to_key_pq))
              ++n_ring;
          ar.begin_object();
          bool r = rct_signatures.serialize_rctsig_base(ar, n_ring, vout.size());
          if (!r || !ar.good()) return false;
          ar.end_object();
        }
      }
      if (!typename Archive<W>::is_saving())
        pruned = true;
      return ar.good();
    }

  private:
    static size_t get_signature_size(const txin_v& tx_in);
  };

  inline transaction::transaction(const transaction &t):
    transaction_prefix(t),
    hash_valid(t.is_hash_valid()),
    prunable_hash_valid(t.is_prunable_hash_valid()),
    blob_size_valid(t.is_blob_size_valid()),
    signatures(t.signatures),
    rct_signatures(t.rct_signatures),
    hash(t.hash),
    prunable_hash(t.prunable_hash),
    blob_size(t.blob_size),
    pruned(t.pruned),
    unprunable_size(t.unprunable_size.load()),
    prefix_size(t.prefix_size.load())
  {}

  inline transaction::transaction(transaction &&t):
    transaction_prefix(std::move(t)),
    hash_valid(t.is_hash_valid()),
    prunable_hash_valid(t.is_prunable_hash_valid()),
    blob_size_valid(t.is_blob_size_valid()),
    signatures(std::move(t.signatures)),
    rct_signatures(std::move(t.rct_signatures)),
    hash(std::move(t.hash)),
    prunable_hash(std::move(t.prunable_hash)),
    blob_size(std::move(t.blob_size)),
    pruned(t.pruned),
    unprunable_size(t.unprunable_size.load()),
    prefix_size(t.prefix_size.load())
  {
    t.set_null();
  }

  inline transaction &transaction::operator=(const transaction &t)
  {
    if (this == std::addressof(t))
      return *this;

    transaction_prefix::operator=(t);

    set_hash_valid(t.is_hash_valid());
    set_prunable_hash_valid(t.is_prunable_hash_valid());
    set_blob_size_valid(t.is_blob_size_valid());
    signatures = t.signatures;
    rct_signatures = t.rct_signatures;
    hash = t.hash;
    prunable_hash = t.prunable_hash;
    blob_size = t.blob_size;
    pruned = t.pruned;
    unprunable_size = t.unprunable_size.load();
    prefix_size = t.prefix_size.load();
    return *this;
  }

  inline transaction &transaction::operator=(transaction &&t)
  {
    if (this == std::addressof(t))
      return *this;

    transaction_prefix::operator=(std::move(t));

    set_hash_valid(t.is_hash_valid());
    set_prunable_hash_valid(t.is_prunable_hash_valid());
    set_blob_size_valid(t.is_blob_size_valid());
    signatures = std::move(t.signatures);
    rct_signatures = std::move(t.rct_signatures);
    hash = std::move(t.hash);
    prunable_hash = std::move(t.prunable_hash);
    blob_size = std::move(t.blob_size);
    pruned = std::move(t.pruned);
    unprunable_size = t.unprunable_size.load();
    prefix_size = t.prefix_size.load();

    t.set_null();
    return *this;
  }

  inline
  transaction::transaction():
    transaction_prefix(),
    hash_valid(false),
    prunable_hash_valid(false),
    blob_size_valid(false),
    signatures(),
    rct_signatures{},
    hash{},
    prunable_hash{},
    blob_size(0),
    pruned(false),
    unprunable_size(0),
    prefix_size(0)
  {
    // set_null() incurs atomic fence penalties
  }

  inline
  void transaction::set_null()
  {
    transaction_prefix::set_null();
    signatures.clear();
    rct_signatures = rct::rctSig{};
    set_hash_valid(false);
    set_prunable_hash_valid(false);
    set_blob_size_valid(false);
    pruned = false;
    unprunable_size = 0;
    prefix_size = 0;
  }

  inline
  void transaction::invalidate_hashes()
  {
    set_hash_valid(false);
    set_prunable_hash_valid(false);
    set_blob_size_valid(false);
  }

  inline
  size_t transaction::get_signature_size(const txin_v& tx_in)
  {
    struct txin_signature_size_visitor : public boost::static_visitor<size_t>
    {
      size_t operator()(const txin_gen& txin) const{return 0;}
      size_t operator()(const txin_to_script& txin) const{return 0;}
      size_t operator()(const txin_to_scripthash& txin) const{return 0;}
      size_t operator()(const txin_to_key& txin) const {return txin.key_offsets.size();}
      // HIDERING Phase 5: a PQ transparent input carries its ML-DSA-87 signature inside the
      // input struct itself, not in the v1 ring-signature vector → zero v1 signatures.
      size_t operator()(const txin_to_key_pq& txin) const {return 0;}
    };

    return boost::apply_visitor(txin_signature_size_visitor(), tx_in);
  }



  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct block_header
  {
    uint8_t major_version;
    uint8_t minor_version;  // now used as a voting mechanism, rather than how this particular block is built
    uint64_t timestamp;
    crypto::hash  prev_id;
    uint32_t nonce;

    BEGIN_SERIALIZE()
      VARINT_FIELD(major_version)
      VARINT_FIELD(minor_version)
      VARINT_FIELD(timestamp)
      FIELD(prev_id)
      FIELD(nonce)
    END_SERIALIZE()
  };

  struct block: public block_header
  {
  private:
    // hash cash
    mutable std::atomic<bool> hash_valid;

  public:
    block(): block_header(), hash_valid(false) {}

    block(const block &b):
      block_header(b),
      hash_valid(b.is_hash_valid()),
      miner_tx(b.miner_tx),
      tx_hashes(b.tx_hashes),
      hash(b.hash)
    {}
    block(block &&b):
      block_header(std::move(b)),
      hash_valid(b.is_hash_valid()),
      miner_tx(std::move(b.miner_tx)),
      tx_hashes(std::move(b.tx_hashes)),
      hash(std::move(b.hash))
    {
      b.miner_tx.set_null();
      b.tx_hashes.clear();
    }
    block &operator=(const block &b)
    {
      if(this != std::addressof(b))
      {
        block_header::operator=(b);
        hash_valid = b.is_hash_valid();
        miner_tx = b.miner_tx;
        tx_hashes = b.tx_hashes;
        hash = b.hash;
      }
      return *this;
    }
    block &operator=(block &&b)
    {
      if (this != std::addressof(b))
      {
        block_header::operator=(std::move(b));
        hash_valid = b.is_hash_valid();
        miner_tx = std::move(b.miner_tx);
        tx_hashes = std::move(b.tx_hashes);
        hash = std::move(b.hash);
        b.miner_tx.set_null();
        b.tx_hashes.clear();
      }
      return *this;
    }
    void invalidate_hashes() { set_hash_valid(false); }
    bool is_hash_valid() const { return hash_valid.load(std::memory_order_acquire); }
    void set_hash_valid(bool v) const { hash_valid.store(v,std::memory_order_release); }
    void set_hash(const crypto::hash &h) const { hash = h; set_hash_valid(true); }

    transaction miner_tx;
    std::vector<crypto::hash> tx_hashes;

    // hash cash
    mutable crypto::hash hash;

    BEGIN_SERIALIZE_OBJECT()
      if (!typename Archive<W>::is_saving())
        set_hash_valid(false);

      FIELDS(*static_cast<block_header *>(this))
      FIELD(miner_tx)
      FIELD(tx_hashes)
      if (tx_hashes.size() > CRYPTONOTE_MAX_TX_PER_BLOCK)
        return false;
    END_SERIALIZE()
  };


  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct account_public_address
  {
    crypto::public_key m_spend_public_key;
    crypto::public_key m_view_public_key;

    // HIDERING Phase 5 (HFv16): post-quantum BQ... addresses additionally carry a
    // ML-KEM-1024 encapsulation key (1568 bytes = crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES).
    // It is present ONLY for BQ... addresses (is_pq() == true). Classic B... addresses
    // leave it boost::none. The field is intentionally absent from BOTH serialization
    // maps below (and from account_boost_serialization.h), so the on-wire / base58 /
    // wallet-file encoding of classic B... addresses is byte-for-byte unchanged; the
    // BQ... key is (de)serialized out-of-band by get_account_address_{as,from}_str_pq().
    boost::optional<std::array<uint8_t, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES>> pq_kyber_pk;

    // Spec 2e — the recipient-held authorisation factor of a BQ... address, carried the same
    // out-of-band way as pq_kyber_pk (absent from BOTH serialization maps below, so classic
    // B... addresses stay byte-for-byte identical everywhere).
    //
    //  * pq_auth_commit: a 32-byte OPAQUE commitment to that factor. The sender copies it into
    //    the output's binding tag; the spender later reveals the factor and the validator
    //    checks it opens this commitment. That check IS the C-1 binding.
    //  * pq_auth_ver: which factor the commitment is for (::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER
    //    today). Kept beside the commitment because it is part of its preimage.
    boost::optional<std::array<uint8_t, 32>> pq_auth_commit;
    uint8_t pq_auth_ver = 0;

    // True iff this is a post-quantum BQ... address (carries a ML-KEM-1024 key).
    bool is_pq() const { return pq_kyber_pk.is_initialized(); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(m_spend_public_key)
      FIELD(m_view_public_key)
    END_SERIALIZE()

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE_VAL_POD_AS_BLOB_FORCE(m_spend_public_key)
      KV_SERIALIZE_VAL_POD_AS_BLOB_FORCE(m_view_public_key)
    END_KV_SERIALIZE_MAP()

    bool operator==(const account_public_address& rhs) const
    {
      return m_spend_public_key == rhs.m_spend_public_key &&
             m_view_public_key == rhs.m_view_public_key;
    }

    bool operator!=(const account_public_address& rhs) const
    {
      return !(*this == rhs);
    }
  };

  struct keypair
  {
    crypto::public_key pub;
    crypto::secret_key sec;

    static inline keypair generate(hw::device &hwdev)
    {
      keypair k;
      hwdev.generate_keys(k.pub, k.sec);
      return k;
    }
  };
  //---------------------------------------------------------------

}

namespace std {
  template <>
  struct hash<cryptonote::account_public_address>
  {
    std::size_t operator()(const cryptonote::account_public_address& addr) const
    {
      // https://stackoverflow.com/a/17017281
      size_t res = 17;
      res = res * 31 + hash<crypto::public_key>()(addr.m_spend_public_key);
      res = res * 31 + hash<crypto::public_key>()(addr.m_view_public_key);
      return res;
    }
  };
}

BLOB_SERIALIZER(cryptonote::txout_to_key);
BLOB_SERIALIZER(cryptonote::txout_to_scripthash);

VARIANT_TAG(binary_archive, cryptonote::txin_gen, 0xff);
VARIANT_TAG(binary_archive, cryptonote::txin_to_script, 0x0);
VARIANT_TAG(binary_archive, cryptonote::txin_to_scripthash, 0x1);
VARIANT_TAG(binary_archive, cryptonote::txin_to_key, 0x2);
VARIANT_TAG(binary_archive, cryptonote::txin_to_key_pq, 0x3); // HIDERING Phase 5 (HFv16)
VARIANT_TAG(binary_archive, cryptonote::txout_to_script, 0x0);
VARIANT_TAG(binary_archive, cryptonote::txout_to_scripthash, 0x1);
VARIANT_TAG(binary_archive, cryptonote::txout_to_key, 0x2);
VARIANT_TAG(binary_archive, cryptonote::txout_to_tagged_key, 0x3);
VARIANT_TAG(binary_archive, cryptonote::transaction, 0xcc);
VARIANT_TAG(binary_archive, cryptonote::block, 0xbb);

VARIANT_TAG(json_archive, cryptonote::txin_gen, "gen");
VARIANT_TAG(json_archive, cryptonote::txin_to_script, "script");
VARIANT_TAG(json_archive, cryptonote::txin_to_scripthash, "scripthash");
VARIANT_TAG(json_archive, cryptonote::txin_to_key, "key");
VARIANT_TAG(json_archive, cryptonote::txin_to_key_pq, "key_pq");
VARIANT_TAG(json_archive, cryptonote::txout_to_script, "script");
VARIANT_TAG(json_archive, cryptonote::txout_to_scripthash, "scripthash");
VARIANT_TAG(json_archive, cryptonote::txout_to_key, "key");
VARIANT_TAG(json_archive, cryptonote::txout_to_tagged_key, "tagged_key");
VARIANT_TAG(json_archive, cryptonote::transaction, "tx");
VARIANT_TAG(json_archive, cryptonote::block, "block");

VARIANT_TAG(debug_archive, cryptonote::txin_gen, "gen");
VARIANT_TAG(debug_archive, cryptonote::txin_to_script, "script");
VARIANT_TAG(debug_archive, cryptonote::txin_to_scripthash, "scripthash");
VARIANT_TAG(debug_archive, cryptonote::txin_to_key, "key");
VARIANT_TAG(debug_archive, cryptonote::txin_to_key_pq, "key_pq");
VARIANT_TAG(debug_archive, cryptonote::txout_to_script, "script");
VARIANT_TAG(debug_archive, cryptonote::txout_to_scripthash, "scripthash");
VARIANT_TAG(debug_archive, cryptonote::txout_to_key, "key");
VARIANT_TAG(debug_archive, cryptonote::txout_to_tagged_key, "tagged_key");
VARIANT_TAG(debug_archive, cryptonote::transaction, "tx");
VARIANT_TAG(debug_archive, cryptonote::block, "block");
