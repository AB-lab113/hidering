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

#include "include_base_utils.h"
using namespace epee;

#include "cryptonote_basic_impl.h"
#include "string_tools.h"
#include "serialization/binary_utils.h"
#include "cryptonote_format_utils.h"
#include "cryptonote_config.h"
#include "misc_language.h"
#include "common/base58.h"
#include "crypto/hash.h"
#include "crypto/pqc.h"
#include "int-util.h"
#include "common/dns_utils.h"
#include <array>

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "cn"

namespace cryptonote {

  // Spec 2e: marker | auth_ver | spend | view | kem_pk | auth_commit.
  static constexpr size_t PQ_ADDRESS_PAYLOAD_SIZE =
      1 /*marker*/ + 1 /*auth_ver*/ + 2 * sizeof(crypto::public_key)
      + crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES + 32 /*auth_commit*/;


  struct integrated_address {
    account_public_address adr;
    crypto::hash8 payment_id;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(adr)
      FIELD(payment_id)
    END_SERIALIZE()

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(adr)
      KV_SERIALIZE(payment_id)
    END_KV_SERIALIZE_MAP()
  };

  /************************************************************************/
  /* Cryptonote helper functions                                          */
  /************************************************************************/
  //-----------------------------------------------------------------------------------------------
  size_t get_min_block_weight(uint8_t version)
  {
    if (version < 2)
      return CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V1;
    if (version < 5)
      return CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2;
    return CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5;
  }
  //-----------------------------------------------------------------------------------------------
  size_t get_max_tx_size()
  {
    return CRYPTONOTE_MAX_TX_SIZE;
  }
  //-----------------------------------------------------------------------------------------------
  bool get_block_reward(size_t median_weight, size_t current_block_weight, uint64_t already_generated_coins, uint64_t &reward, uint8_t version) {
    // Hidering Bitcoin-style halving emission - 18M HRG cap (uint64-safe)
    const uint64_t MONEY_SUPPLY_LOCAL = 18000000000000000000ULL; // 18M HRG
    const uint64_t HALVING_INTERVAL_LOCAL = 210000;
    const uint64_t INITIAL_REWARD_LOCAL = 42857142857143ULL; // 42.857142... HRG (= 9e18 / 210000)

    // Cap atteint, plus de reward
    if (already_generated_coins >= MONEY_SUPPLY_LOCAL) {
        reward = 0;
        return true;
    }

    // Calcul exact du nombre de halvings par simulation itérative
    // (évite l'approximation fausse après le 1er halving)
    uint64_t halvings = 0;
    {
        uint64_t coins_counted = 0;
        uint64_t period_reward = INITIAL_REWARD_LOCAL;
        while (period_reward > 0) {
            uint64_t period_coins = period_reward * HALVING_INTERVAL_LOCAL;
            if (coins_counted + period_coins > already_generated_coins)
                break;
            coins_counted += period_coins;
            halvings++;
            period_reward >>= 1;
        }
    }
    
    // Base reward après halvings (division par 2^halvings)
    uint64_t base_reward = INITIAL_REWARD_LOCAL >> halvings;

    // Sécurité : ne pas dépasser le supply max
    if (already_generated_coins + base_reward > MONEY_SUPPLY_LOCAL) {
        base_reward = MONEY_SUPPLY_LOCAL - already_generated_coins;
    }

    // Pas de tail emission (FINAL_SUBSIDY = 0)
    if (base_reward == 0) {
        reward = 0;
        return true;
    }

    // Block weight penalty (garde logique Monero anti-spam)
    uint64_t full_reward_zone = get_min_block_weight(version);
    if (median_weight < full_reward_zone) {
        median_weight = full_reward_zone;
    }

    if (current_block_weight <= median_weight) {
        reward = base_reward;
        return true;
    }

    if (current_block_weight > 2 * median_weight) {
        MERROR("Block cumulative weight is too big: " << current_block_weight << ", expected less than " << 2 * median_weight);
        return false;
    }

    // Penalty proportionnelle au poids du bloc
    uint64_t product_hi;
    uint64_t multiplicand = 2 * median_weight - current_block_weight;
    multiplicand *= current_block_weight;
    uint64_t product_lo = mul128(base_reward, multiplicand, &product_hi);

    uint64_t reward_hi;
    uint64_t reward_lo;
    div128_64(product_hi, product_lo, median_weight, &reward_hi, &reward_lo, NULL, NULL);
    div128_64(reward_hi, reward_lo, median_weight, &reward_hi, &reward_lo, NULL, NULL);
    
    assert(0 == reward_hi);
    assert(reward_lo <= base_reward);

    reward = reward_lo;
    return true;
  }
  //----------------------------------------------------------------------------------
  uint8_t get_account_address_checksum(const public_address_outer_blob& bl)
  {
    const unsigned char* pbuf = reinterpret_cast<const unsigned char*>(&bl);
    uint8_t summ = 0;
    for(size_t i = 0; i!= sizeof(public_address_outer_blob)-1; i++)
      summ += pbuf[i];

    return summ;
  }
  //------------------------------------------------------------------------------------
  uint8_t get_account_integrated_address_checksum(const public_integrated_address_outer_blob& bl)
  {
    const unsigned char* pbuf = reinterpret_cast<const unsigned char*>(&bl);
    uint8_t summ = 0;
    for(size_t i = 0; i!= sizeof(public_integrated_address_outer_blob)-1; i++)
      summ += pbuf[i];

    return summ;
  }
  //-----------------------------------------------------------------------
  std::string get_account_address_as_str(
      network_type nettype
    , bool subaddress
    , account_public_address const & adr
    )
  {
    uint64_t address_prefix = subaddress ? get_config(nettype).CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX : get_config(nettype).CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX;

    return tools::base58::encode_addr(address_prefix, t_serializable_object_to_blob(adr));
  }
  //-----------------------------------------------------------------------
  std::string get_account_integrated_address_as_str(
      network_type nettype
    , account_public_address const & adr
    , crypto::hash8 const & payment_id
    )
  {
    uint64_t integrated_address_prefix = get_config(nettype).CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX;

    integrated_address iadr = {
      adr, payment_id
    };
    return tools::base58::encode_addr(integrated_address_prefix, t_serializable_object_to_blob(iadr));
  }
  //-----------------------------------------------------------------------
  bool is_coinbase(const transaction_prefix& tx)
  {
    if(tx.vin.size() != 1)
      return false;

    if(tx.vin[0].type() != typeid(txin_gen))
      return false;

    return true;
  }
  //-----------------------------------------------------------------------
  bool get_account_address_from_str(
      address_parse_info& info
    , network_type nettype
    , std::string const & str
    )
  {
    uint64_t address_prefix = get_config(nettype).CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX;
    uint64_t integrated_address_prefix = get_config(nettype).CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX;
    uint64_t subaddress_prefix = get_config(nettype).CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX;

    if (2 * sizeof(public_address_outer_blob) != str.size())
    {
      blobdata data;
      uint64_t prefix;
      if (!tools::base58::decode_addr(str, prefix, data))
      {
        LOG_PRINT_L2("Invalid address format");
        return false;
      }

      if (integrated_address_prefix == prefix)
      {
        info.is_subaddress = false;
        info.has_payment_id = true;
      }
      else if (address_prefix == prefix)
      {
        info.is_subaddress = false;
        info.has_payment_id = false;
      }
      else if (subaddress_prefix == prefix)
      {
        // HIDERING Phase 5: prefix 62 is shared with the post-quantum BQ... address.
        // Disambiguate by decoded payload size (subaddress = 64 bytes; BQ = PQ_ADDRESS_PAYLOAD_SIZE,
        // 1666 since PQ-4, 1282 under spec 2e at level 3). parse_binary does not reject trailing bytes, so without this guard
        // a BQ blob would silently parse as a subaddress. The size is taken from the one
        // definition so the two cannot drift apart again.
        if (data.size() == PQ_ADDRESS_PAYLOAD_SIZE)
        {
          // BQ... post-quantum address: parse the ML-KEM-1024 key into info.address (is_pq()==true)
          // so a sender can encapsulate to it. The dedicated parser also checks the marker byte.
          // Short-circuit: the generic two-Ed25519-key parse_binary below only knows the 64-byte
          // layout and would reject the 1666-byte BQ blob.
          bool pq_is_subaddress = false;
          if (!get_account_address_from_str_pq(info.address, str, &pq_is_subaddress))
          {
            LOG_PRINT_L1("Failed to parse BQ... post-quantum address");
            return false;
          }
          info.is_subaddress = pq_is_subaddress;
          info.has_payment_id = false;
          return true;
        }
        if (data.size() != 2 * sizeof(crypto::public_key))
        {
          LOG_PRINT_L2("Prefix " << prefix << " with payload size " << data.size()
            << " is not a classic subaddress nor a BQ... post-quantum address");
          return false;
        }
        info.is_subaddress = true;
        info.has_payment_id = false;
      }
      else {
        LOG_PRINT_L1("Wrong address prefix: " << prefix << ", expected " << address_prefix 
          << " or " << integrated_address_prefix
          << " or " << subaddress_prefix);
        return false;
      }

      if (info.has_payment_id)
      {
        integrated_address iadr;
        if (!::serialization::parse_binary(data, iadr))
        {
          LOG_PRINT_L1("Account public address keys can't be parsed");
          return false;
        }
        info.address = iadr.adr;
        info.payment_id = iadr.payment_id;
      }
      else
      {
        if (!::serialization::parse_binary(data, info.address))
        {
          LOG_PRINT_L1("Account public address keys can't be parsed");
          return false;
        }
      }

      if (!crypto::check_key(info.address.m_spend_public_key) || !crypto::check_key(info.address.m_view_public_key))
      {
        LOG_PRINT_L1("Failed to validate address keys");
        return false;
      }
    }
    else
    {
      // Old address format
      std::string buff;
      if(!string_tools::parse_hexstr_to_binbuff(str, buff))
        return false;

      if(buff.size()!=sizeof(public_address_outer_blob))
      {
        LOG_PRINT_L1("Wrong public address size: " << buff.size() << ", expected size: " << sizeof(public_address_outer_blob));
        return false;
      }

      public_address_outer_blob blob = *reinterpret_cast<const public_address_outer_blob*>(buff.data());


      if(blob.m_ver > CRYPTONOTE_PUBLIC_ADDRESS_TEXTBLOB_VER)
      {
        LOG_PRINT_L1("Unknown version of public address: " << blob.m_ver << ", expected " << CRYPTONOTE_PUBLIC_ADDRESS_TEXTBLOB_VER);
        return false;
      }

      if(blob.check_sum != get_account_address_checksum(blob))
      {
        LOG_PRINT_L1("Wrong public address checksum");
        return false;
      }

      //we success
      info.address = blob.m_address;
      info.is_subaddress = false;
      info.has_payment_id = false;
    }

    return true;
  }
  //-----------------------------------------------------------------------
  // HIDERING Phase 5 (HFv16): post-quantum BQ... address payload layout.
  // A BQ... address base58-encodes, under ::config::CRYPTONOTE_PQ_ADDRESS_PREFIX (62):
  //   marker (1) | m_spend_public_key (32) | m_view_public_key (32) | kyber_pk (1568)
  // Step 6: the leading CRYPTONOTE_PQ_ADDRESS_MARKER byte pins the rendered base58 prefix
  // to "BQ" (the tag alone cannot — see cryptonote_config.h). The ML-KEM-1024 key is carried
  // out-of-band of account_public_address's standard object serialization (which only
  // covers the two Ed25519 keys), so classic B... addresses are entirely unaffected. The
  // 1666-byte payload size is also what disambiguates a BQ... address from a subaddress
  // (64 bytes), which shares the numeric prefix 62.
  //-----------------------------------------------------------------------
  std::string get_account_address_as_str_pq(
      network_type /*nettype*/
    , account_public_address const & adr
    , bool subaddress
    )
  {
    // BQ... addresses are mainnet-only for now (single ::config prefix).
    CHECK_AND_ASSERT_MES(adr.is_pq(), std::string(), "get_account_address_as_str_pq: address carries no ML-KEM-1024 key");

    // Spec 2e: a BQ address without its authorisation commitment is unspendable-by-design —
    // money sent to it could never be authorised post-quantum. Refuse to render one.
    CHECK_AND_ASSERT_MES(adr.pq_auth_commit, std::string(),
        "get_account_address_as_str_pq: address carries no post-quantum authorisation commitment");
    std::string blob;
    blob.reserve(PQ_ADDRESS_PAYLOAD_SIZE);
    // pins the "BQ" prefix, and says whether this is a subaddress (see the header)
    blob.push_back(static_cast<char>(subaddress ? ::config::CRYPTONOTE_PQ_SUBADDRESS_MARKER
                                                : ::config::CRYPTONOTE_PQ_ADDRESS_MARKER));
    // Spec 2e (T4): the version byte comes BEFORE any interpretable field.
    blob.push_back(static_cast<char>(adr.pq_auth_ver));
    blob.append(reinterpret_cast<const char*>(&adr.m_spend_public_key), sizeof(crypto::public_key));
    blob.append(reinterpret_cast<const char*>(&adr.m_view_public_key), sizeof(crypto::public_key));
    blob.append(reinterpret_cast<const char*>(adr.pq_kyber_pk->data()), crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES);
    blob.append(reinterpret_cast<const char*>(adr.pq_auth_commit->data()), 32);
    return tools::base58::encode_addr(::config::CRYPTONOTE_PQ_ADDRESS_PREFIX, blob);
  }
  //-----------------------------------------------------------------------
  bool get_account_address_from_str_pq(
      account_public_address& addr
    , std::string const & str
    , bool* is_subaddress
    )
  {
    blobdata data;
    uint64_t prefix;
    if (!tools::base58::decode_addr(str, prefix, data))
    {
      LOG_PRINT_L2("Invalid BQ... address format");
      return false;
    }
    if (prefix != ::config::CRYPTONOTE_PQ_ADDRESS_PREFIX)
    {
      // Not a post-quantum address — caller should fall back to the classic parser.
      LOG_PRINT_L2("Not a post-quantum BQ... address: prefix " << prefix
        << ", expected " << ::config::CRYPTONOTE_PQ_ADDRESS_PREFIX);
      return false;
    }
    if (data.size() != PQ_ADDRESS_PAYLOAD_SIZE)
    {
      LOG_PRINT_L1("Wrong BQ... address payload size: " << data.size()
        << ", expected " << PQ_ADDRESS_PAYLOAD_SIZE);
      return false;
    }

    account_public_address out = AUTO_VAL_INIT(out);
    const char* p = data.data();
    // Step 6: leading marker byte pins the "BQ" prefix; reject anything else so a blob
    // that merely shares the (subaddress) prefix 62 and size can't masquerade as BQ.
    // Decision 4: the marker also tells a primary BQ address from a BQ subaddress.
    const uint8_t marker = static_cast<uint8_t>(*p);
    if (marker != ::config::CRYPTONOTE_PQ_ADDRESS_MARKER && marker != ::config::CRYPTONOTE_PQ_SUBADDRESS_MARKER)
    {
      LOG_PRINT_L1("Wrong BQ... address marker byte: " << (int)marker
        << ", expected " << (int)::config::CRYPTONOTE_PQ_ADDRESS_MARKER
        << " or " << (int)::config::CRYPTONOTE_PQ_SUBADDRESS_MARKER);
      return false;
    }
    p += 1;
    // Spec 2e (T4): read the version BEFORE interpreting anything else, and refuse a version
    // we do not know instead of parsing fields under unverified assumptions.
    const uint8_t auth_ver = static_cast<uint8_t>(*p);
    if (auth_ver != ::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER)
    {
      LOG_PRINT_L1("Unknown BQ... address authorisation version: " << (int)auth_ver
        << ", this build understands " << (int)::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER);
      return false;
    }
    out.pq_auth_ver = auth_ver;
    p += 1;
    memcpy(&out.m_spend_public_key, p, sizeof(crypto::public_key));
    p += sizeof(crypto::public_key);
    memcpy(&out.m_view_public_key, p, sizeof(crypto::public_key));
    p += sizeof(crypto::public_key);
    std::array<uint8_t, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES> kpk;
    memcpy(kpk.data(), p, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES);
    out.pq_kyber_pk = kpk;
    p += crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES;
    std::array<uint8_t, 32> commit;
    memcpy(commit.data(), p, 32);
    out.pq_auth_commit = commit;

    if (!crypto::check_key(out.m_spend_public_key) || !crypto::check_key(out.m_view_public_key))
    {
      LOG_PRINT_L1("Failed to validate BQ... address Ed25519 keys");
      return false;
    }

    addr = out;
    if (is_subaddress)
      *is_subaddress = (marker == ::config::CRYPTONOTE_PQ_SUBADDRESS_MARKER);
    return true;
  }
  //--------------------------------------------------------------------------------
  bool get_account_address_from_str_or_url(
      address_parse_info& info
    , network_type nettype
    , const std::string& str_or_url
    , std::function<std::string(const std::string&, const std::vector<std::string>&, bool)> dns_confirm
    )
  {
    if (get_account_address_from_str(info, nettype, str_or_url))
      return true;
    bool dnssec_valid;
    std::string address_str = tools::dns_utils::get_account_address_as_str_from_url(str_or_url, dnssec_valid, dns_confirm);
    return !address_str.empty() &&
      get_account_address_from_str(info, nettype, address_str);
  }
  //--------------------------------------------------------------------------------
  bool operator ==(const cryptonote::transaction& a, const cryptonote::transaction& b) {
    return cryptonote::get_transaction_hash(a) == cryptonote::get_transaction_hash(b);
  }

  bool operator ==(const cryptonote::block& a, const cryptonote::block& b) {
    return cryptonote::get_block_hash(a) == cryptonote::get_block_hash(b);
  }
  //--------------------------------------------------------------------------------
  int compare_hash32_reversed_nbits(const crypto::hash& ha, const crypto::hash& hb, unsigned int nbits)
  {
    static_assert(sizeof(uint64_t) * 4 == sizeof(crypto::hash), "hash is wrong size");

    // We have to copy these buffers b/c of the strict aliasing rule
    uint64_t va[4];
    memcpy(va, &ha, sizeof(crypto::hash));
    uint64_t vb[4];
    memcpy(vb, &hb, sizeof(crypto::hash));

    for (int n = 3; n >= 0 && nbits; --n)
    {
      const unsigned int msb_nbits = std::min<unsigned int>(64, nbits);
      const uint64_t lsb_nbits_dropped = static_cast<uint64_t>(64 - msb_nbits);
      const uint64_t van = SWAP64LE(va[n]) >> lsb_nbits_dropped;
      const uint64_t vbn = SWAP64LE(vb[n]) >> lsb_nbits_dropped;
      nbits -= msb_nbits;

      if (van < vbn) return -1; else if (van > vbn) return 1;
    }

    return 0;
  }

  crypto::hash make_hash32_loose_template(unsigned int nbits, const crypto::hash& h)
  {
    static_assert(sizeof(uint64_t) * 4 == sizeof(crypto::hash), "hash is wrong size");

    // We have to copy this buffer b/c of the strict aliasing rule
    uint64_t vh[4];
    memcpy(vh, &h, sizeof(crypto::hash));

    for (int n = 3; n >= 0; --n)
    {
      const unsigned int msb_nbits = std::min<unsigned int>(64, nbits);
      const uint64_t mask = msb_nbits ? (~((std::uint64_t(1) << (64 - msb_nbits)) - 1)) : 0;
      nbits -= msb_nbits;

      vh[n] &= SWAP64LE(mask);
    }

    crypto::hash res;
    memcpy(&res, vh, sizeof(crypto::hash));
    return res;
  }
  //--------------------------------------------------------------------------------
}

//--------------------------------------------------------------------------------
bool parse_hash256(const std::string &str_hash, crypto::hash& hash)
{
  std::string buf;
  bool res = epee::string_tools::parse_hexstr_to_binbuff(str_hash, buf);
  if (!res || buf.size() != sizeof(crypto::hash))
  {
    MERROR("invalid hash format: " << str_hash);
    return false;
  }
  else
  {
    buf.copy(reinterpret_cast<char *>(&hash), sizeof(crypto::hash));
    return true;
  }
}
