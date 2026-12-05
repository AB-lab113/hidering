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

#include <fstream>

#include "include_base_utils.h"
#include "account.h"
#include "warnings.h"
#include "crypto/crypto.h"
extern "C"
{
#include "crypto/keccak.h"
}
#include "cryptonote_basic_impl.h"
#include "cryptonote_format_utils.h"
#include "cryptonote_config.h"

#undef MONERO_DEFAULT_LOG_CATEGORY
#define MONERO_DEFAULT_LOG_CATEGORY "account"

using namespace std;

DISABLE_VS_WARNINGS(4244 4345)

  namespace cryptonote
{
  // Spec 2f: the address' auth_ver and the input's auth_type name the same scheme, and both
  // enter the binding tag (wallet: the address' value; validator: the input's). Keep them equal.
  static_assert(::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER == crypto::pqc::PQ_AUTH_TYPE_MLDSA87_SLHDSA256S,
                "BQ address auth_ver and BQ input auth_type must agree");


  //-----------------------------------------------------------------
  hw::device& account_keys::get_device() const  {
    return *m_device;
  }
  //-----------------------------------------------------------------
  void account_keys::set_device( hw::device &hwdev)  {
    m_device = &hwdev;
    MCDEBUG("device", "account_keys::set_device device type: "<<typeid(hwdev).name());
  }
  //-----------------------------------------------------------------
  static void derive_key(const crypto::chacha_key &base_key, crypto::chacha_key &key)
  {
    static_assert(sizeof(base_key) == sizeof(crypto::hash), "chacha key and hash should be the same size");
    epee::mlocked<tools::scrubbed_arr<char, sizeof(base_key)+1>> data;
    memcpy(data.data(), &base_key, sizeof(base_key));
    data[sizeof(base_key)] = config::HASH_KEY_MEMORY;
    crypto::generate_chacha_key(data.data(), sizeof(data), key, 1);
  }
  //-----------------------------------------------------------------
  static epee::wipeable_string get_key_stream(const crypto::chacha_key &base_key, const crypto::chacha_iv &iv, size_t bytes)
  {
    // derive a new key
    crypto::chacha_key key;
    derive_key(base_key, key);

    // chacha
    epee::wipeable_string buffer0(std::string(bytes, '\0'));
    epee::wipeable_string buffer1 = buffer0;
    crypto::chacha20(buffer0.data(), buffer0.size(), key, iv, buffer1.data());
    return buffer1;
  }
  //-----------------------------------------------------------------
  void account_keys::xor_with_key_stream(const crypto::chacha_key &key)
  {
    // HIDERING Phase 5 (HFv16): when a ML-KEM-1024 BQ keypair is present, its secret key
    // (kyber_sk, ML_KEM_1024_SECRET_KEY_BYTES = 3168 B) is encrypted alongside the Ed25519
    // secrets, appended after the multisig keys in the derived stream. The public half
    // (kyber_pk) is not secret and is left in the clear. Classic wallets have
    // pq_keys == boost::none, so the stream length and on-disk bytes are unchanged.
    // audit C-1: the persistent ML-DSA-87 signing key (dilithium_sk) is encrypted
    // alongside kyber_sk and the Ed25519 secrets, appended after it in the derived stream.
    // audit CRIT-4 (decision R2a): the post-quantum root secret is appended LAST. The
    // stream is consumed positionally, so anything new has to go at the end or every
    // existing BQ .keys file would decrypt to garbage.
    // PQ-4: when an old level-3 .keys file is being read, its ML-KEM-768 / ML-DSA-65 blobs
    // were dropped on load but still occupy their place in the stream; the m_legacy_* skips
    // step over it so pq_root is decrypted from the right bytes (see account.h).
    const size_t pq_sk_bytes = (pq_keys ? crypto::pqc::ML_KEM_1024_SECRET_KEY_BYTES : m_legacy_pq_kem_skip)
                             + (pq_dilithium ? crypto::pqc::ML_DSA_87_SECRET_KEY_BYTES : m_legacy_pq_dsa_skip)
                             + (pq_root ? sizeof(crypto::secret_key) : 0);
    // encrypt a large enough byte stream with chacha20
    epee::wipeable_string key_stream = get_key_stream(key, m_encryption_iv, sizeof(crypto::secret_key) * (2 + m_multisig_keys.size()) + pq_sk_bytes);
    const char *ptr = key_stream.data();
    for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
      m_spend_secret_key.data[i] ^= *ptr++;
    for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
      m_view_secret_key.data[i] ^= *ptr++;
    for (crypto::secret_key &k: m_multisig_keys)
    {
      for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
        k.data[i] ^= *ptr++;
    }
    if (pq_keys)
    {
      for (size_t i = 0; i < crypto::pqc::ML_KEM_1024_SECRET_KEY_BYTES; ++i)
        pq_keys->kyber_sk[i] ^= *ptr++;
    }
    else
      ptr += m_legacy_pq_kem_skip;
    if (pq_dilithium)
    {
      for (size_t i = 0; i < crypto::pqc::ML_DSA_87_SECRET_KEY_BYTES; ++i)
        pq_dilithium->dilithium_sk[i] ^= *ptr++;
    }
    else
      ptr += m_legacy_pq_dsa_skip;
    if (pq_root)
    {
      for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
        pq_root->data[i] ^= *ptr++;
    }
  }
  //-----------------------------------------------------------------
  void account_keys::encrypt(const crypto::chacha_key &key)
  {
    m_encryption_iv = crypto::rand<crypto::chacha_iv>();
    xor_with_key_stream(key);
  }
  //-----------------------------------------------------------------
  void account_keys::decrypt(const crypto::chacha_key &key)
  {
    xor_with_key_stream(key);
  }
  //-----------------------------------------------------------------
  void account_keys::encrypt_viewkey(const crypto::chacha_key &key)
  {
    // encrypt a large enough byte stream with chacha20
    epee::wipeable_string key_stream = get_key_stream(key, m_encryption_iv, sizeof(crypto::secret_key) * 2);
    const char *ptr = key_stream.data();
    ptr += sizeof(crypto::secret_key);
    for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
      m_view_secret_key.data[i] ^= *ptr++;
  }
  //-----------------------------------------------------------------
  void account_keys::decrypt_viewkey(const crypto::chacha_key &key)
  {
    encrypt_viewkey(key);
  }
  //-----------------------------------------------------------------
  account_base::account_base()
  {
    set_null();
  }
  //-----------------------------------------------------------------
  void account_base::set_null()
  {
    m_keys = account_keys();
    m_creation_timestamp = 0;
  }
  //-----------------------------------------------------------------
  void account_base::deinit()
  {
    try{
      m_keys.get_device().disconnect();
    } catch (const std::exception &e){
      MERROR("Device disconnect exception: " << e.what());
    }
  }
  //-----------------------------------------------------------------
  void account_base::forget_spend_key()
  {
    m_keys.m_spend_secret_key = crypto::secret_key();
    m_keys.m_multisig_keys.clear();
  }
  //-----------------------------------------------------------------
  void account_base::forget_pq_keys()
  {
    if (m_keys.pq_keys)
    {
      crypto::pqc::pq_stealth_keys &k = *m_keys.pq_keys;
      memwipe(&k, sizeof(k));
    }
    if (m_keys.pq_dilithium)
    {
      crypto::pqc::pq_dilithium_keys &k = *m_keys.pq_dilithium;
      memwipe(&k, sizeof(k));
    }
    m_keys.pq_keys = boost::none;
    m_keys.pq_dilithium = boost::none;
    m_keys.pq_root = boost::none;        // crypto::secret_key scrubs itself
    // Nothing post-quantum is left in the key stream, so no legacy skip applies either.
    m_keys.m_legacy_pq_kem_skip = 0;
    m_keys.m_legacy_pq_dsa_skip = 0;
    // The address goes back to classic: is_pq() false, no BQ address to render.
    m_keys.m_account_address.pq_kyber_pk = boost::none;
    m_keys.m_account_address.pq_auth_commit = boost::none;
    m_keys.m_account_address.pq_auth_ver = 0;
  }
  //-----------------------------------------------------------------
  void account_base::set_spend_key(const crypto::secret_key& spend_secret_key)
  {
    // make sure derived spend public key matches saved public spend key
    crypto::public_key spend_public_key;
    crypto::secret_key_to_public_key(spend_secret_key, spend_public_key);
    CHECK_AND_ASSERT_THROW_MES(m_keys.m_account_address.m_spend_public_key == spend_public_key,
        "Unexpected derived public spend key");

    m_keys.m_spend_secret_key = spend_secret_key;
  }
  //-----------------------------------------------------------------
  crypto::secret_key account_base::generate(const crypto::secret_key& recovery_key, bool recover, bool two_random)
  {
    crypto::secret_key first = generate_keys(m_keys.m_account_address.m_spend_public_key, m_keys.m_spend_secret_key, recovery_key, recover);

    // rng for generating second set of keys is hash of first rng.  means only one set of electrum-style words needed for recovery
    crypto::secret_key second;
    keccak((uint8_t *)&m_keys.m_spend_secret_key, sizeof(crypto::secret_key), (uint8_t *)&second, sizeof(crypto::secret_key));

    generate_keys(m_keys.m_account_address.m_view_public_key, m_keys.m_view_secret_key, second, two_random ? false : true);

    struct tm timestamp = {0};
    timestamp.tm_year = 2014 - 1900;  // year 2014
    timestamp.tm_mon = 6 - 1;  // month june
    timestamp.tm_mday = 8;  // 8th of june
    timestamp.tm_hour = 0;
    timestamp.tm_min = 0;
    timestamp.tm_sec = 0;

    if (recover)
    {
      m_creation_timestamp = mktime(&timestamp);
      if (m_creation_timestamp == (uint64_t)-1) // failure
        m_creation_timestamp = 0; // lowest value
    }
    else
    {
      m_creation_timestamp = time(NULL);
    }
    return first;
  }
  //-----------------------------------------------------------------
  void account_base::create_from_keys(const cryptonote::account_public_address& address, const crypto::secret_key& spendkey, const crypto::secret_key& viewkey)
  {
    m_keys.m_account_address = address;
    m_keys.m_spend_secret_key = spendkey;
    m_keys.m_view_secret_key = viewkey;

    struct tm timestamp = {0};
    timestamp.tm_year = 2014 - 1900;  // year 2014
    timestamp.tm_mon = 4 - 1;  // month april
    timestamp.tm_mday = 15;  // 15th of april
    timestamp.tm_hour = 0;
    timestamp.tm_min = 0;
    timestamp.tm_sec = 0;

    m_creation_timestamp = mktime(&timestamp);
    if (m_creation_timestamp == (uint64_t)-1) // failure
      m_creation_timestamp = 0; // lowest value
  }

  //-----------------------------------------------------------------
  void account_base::create_from_device(const std::string &device_name)
  {
    hw::device &hwdev =  hw::get_device(device_name);
    hwdev.set_name(device_name);
    create_from_device(hwdev);
  }

  void account_base::create_from_device(hw::device &hwdev)
  {
    m_keys.set_device(hwdev);
    MCDEBUG("device", "device type: "<<typeid(hwdev).name());
    CHECK_AND_ASSERT_THROW_MES(hwdev.init(), "Device init failed");
    CHECK_AND_ASSERT_THROW_MES(hwdev.connect(), "Device connect failed");
    try {
      CHECK_AND_ASSERT_THROW_MES(hwdev.get_public_address(m_keys.m_account_address), "Cannot get a device address");
      CHECK_AND_ASSERT_THROW_MES(hwdev.get_secret_keys(m_keys.m_view_secret_key, m_keys.m_spend_secret_key), "Cannot get device secret");
    } catch (const std::exception &e){
      hwdev.disconnect();
      throw;
    }
    struct tm timestamp = {0};
    timestamp.tm_year = 2014 - 1900;  // year 2014
    timestamp.tm_mon = 4 - 1;  // month april
    timestamp.tm_mday = 15;  // 15th of april
    timestamp.tm_hour = 0;
    timestamp.tm_min = 0;
    timestamp.tm_sec = 0;

    m_creation_timestamp = mktime(&timestamp);
    if (m_creation_timestamp == (uint64_t)-1) // failure
      m_creation_timestamp = 0; // lowest value
  }

  //-----------------------------------------------------------------
  void account_base::create_from_viewkey(const cryptonote::account_public_address& address, const crypto::secret_key& viewkey)
  {
    crypto::secret_key fake;
    memset(&unwrap(unwrap(fake)), 0, sizeof(fake));
    create_from_keys(address, fake, viewkey);
  }
  //-----------------------------------------------------------------
  bool account_base::make_multisig(const crypto::secret_key &view_secret_key, const crypto::secret_key &spend_secret_key, const crypto::public_key &spend_public_key, const std::vector<crypto::secret_key> &multisig_keys)
  {
    m_keys.m_account_address.m_spend_public_key = spend_public_key;
    m_keys.m_view_secret_key = view_secret_key;
    m_keys.m_spend_secret_key = spend_secret_key;
    m_keys.m_multisig_keys = multisig_keys;
    return crypto::secret_key_to_public_key(view_secret_key, m_keys.m_account_address.m_view_public_key);
  }
  //-----------------------------------------------------------------
  const account_keys& account_base::get_keys() const
  {
    return m_keys;
  }
  //-----------------------------------------------------------------
  account_keys& account_base::get_keys_nonconst()
  {
    return m_keys;
  }
  //-----------------------------------------------------------------
  // HIDERING Phase 5 (HFv16): attach a ML-KEM-1024 + ML-DSA-87 keypair to `keys`, turning
  // its account_public_address into a BQ... (post-quantum) address. Additive and opt-in.
  //
  // audit M-4: the PQ keypair is derived DETERMINISTICALLY from a root secret, so a restore
  // regenerates the exact same BQ... keys instead of fresh random ones that would strand any
  // BQ funds. audit CRIT-4 (decision R2a): that root is no longer the Ed25519 spend key —
  // it is keys.pq_root, independent entropy with its own mnemonic. The root flows through
  // domain-separated SHAKE256 (pqc_keygen_from_seed), so it is not recoverable from the PQ
  // material either. See docs/audit/design_2c_pq_root_shor_resistance.md.
  const crypto::secret_key* get_pq_root_secret(const account_keys& keys)
  {
    return keys.pq_root ? &*keys.pq_root : nullptr;
  }
  //-----------------------------------------------------------------
  crypto::secret_key generate_pq_root_secret()
  {
    // audit CRIT-4: fresh system entropy, with NO input from m_spend_secret_key or
    // m_view_secret_key. Not an Ed25519 scalar — deliberately not reduced mod l.
    crypto::secret_key root;
    crypto::rand(sizeof(root), reinterpret_cast<uint8_t*>(root.data));
    return root;
  }
  //-----------------------------------------------------------------
  bool generate_pq_keys(account_keys& keys, const crypto::secret_key& pq_root)
  {
    crypto::pqc::pq_public_key pq_pk;
    crypto::pqc::pq_secret_key pq_sk;
    if (!crypto::pqc::pqc_keygen_from_seed(
            reinterpret_cast<const uint8_t*>(&pq_root),
            sizeof(crypto::secret_key), pq_pk, pq_sk))
    {
      MERROR("generate_pq_keys: liboqs ML-KEM-1024/ML-DSA-87 seed-derived keygen failed");
      return false;
    }

    // audit CRIT-4: keep the root itself — every subaddress ML-KEM pair is redrived from
    // it on demand, and it is what the user's BQ mnemonic backs up.
    keys.pq_root = pq_root;
    // PQ-4: the level-5 keys set below take the place the old level-3 blobs had in the key
    // stream, so the skips used to read an old .keys file no longer apply.
    keys.m_legacy_pq_kem_skip = 0;
    keys.m_legacy_pq_dsa_skip = 0;

    // Stealth (KEM) keypair: the ML-KEM-1024 half drives BQ... address derivation.
    crypto::pqc::pq_stealth_keys sk{};
    memcpy(sk.kyber_pk, pq_pk.kyber_pk, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES);
    memcpy(sk.kyber_sk, pq_sk.kyber_sk, crypto::pqc::ML_KEM_1024_SECRET_KEY_BYTES);
    keys.pq_keys = sk;

    // audit C-1: keep the ML-DSA-87 half too, as the account's PERSISTENT signing key
    // (used by construct_tx instead of a per-tx throwaway). Persisted encrypted, exactly
    // like kyber_sk (see account.h / xor_with_key_stream).
    crypto::pqc::pq_dilithium_keys dk{};
    memcpy(dk.dilithium_pk, pq_pk.dilithium_pk, crypto::pqc::ML_DSA_87_PUBLIC_KEY_BYTES);
    memcpy(dk.dilithium_sk, pq_sk.dilithium_sk, crypto::pqc::ML_DSA_87_SECRET_KEY_BYTES);
    keys.pq_dilithium = dk;

    // Publish the ML-KEM-1024 public key on the address so is_pq() == true.
    std::array<uint8_t, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES> kpk{};
    memcpy(kpk.data(), pq_pk.kyber_pk, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES);
    keys.m_account_address.pq_kyber_pk = kpk;

    // audit M4: the secret material now lives in the mlocked keys.pq_keys / keys.pq_dilithium
    // members (pinned against swap). Scrub the plaintext keygen output and the transient
    // un-mlocked stack copies (pq_sk, sk, dk) so no unprotected residue is left on the stack.
    memwipe(&pq_sk, sizeof(pq_sk));
    memwipe(&sk, sizeof(sk));
    memwipe(&dk, sizeof(dk));

    // Spec 2e/2f: publish the commitment to the account's two identity keys. The address is
    // the ONLY place it appears; the chain never sees it until a spend reveals the keys.
    return refresh_pq_primary_auth_commit(keys);
  }
  //-----------------------------------------------------------------
  bool refresh_pq_primary_auth_commit(account_keys& keys)
  {
    // Drop any previous value first: on failure the address must have NO commitment (and so
    // refuse to render, see get_account_address_as_str_pq) rather than a stale one.
    keys.m_account_address.pq_auth_commit = boost::none;
    std::array<uint8_t, 32> commit{};
    if (!compute_pq_auth_commit(keys, subaddress_index{0, 0}, commit))
    {
      MERROR("refresh_pq_primary_auth_commit: cannot derive the BQ identity keys of (0,0)");
      return false;
    }
    keys.m_account_address.pq_auth_commit = commit;
    keys.m_account_address.pq_auth_ver = ::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER;
    return true;
  }
  //-----------------------------------------------------------------
  std::string get_pq_address_str(const account_keys& keys, network_type nettype)
  {
    if (!keys.m_account_address.is_pq())
    {
      MWARNING("get_pq_address_str: account has no ML-KEM-1024 key (not a BQ... address)");
      return std::string();
    }
    return get_account_address_as_str_pq(nettype, keys.m_account_address);
  }
  //-----------------------------------------------------------------
  bool generate_pq_subaddress_keys(const account_keys& keys, const subaddress_index& index,
                                   crypto::pqc::pq_stealth_keys& out)
  {
    if (!keys.pq_keys)
      return false;
    if (index.is_zero())
    {
      out = *keys.pq_keys;
      return true;
    }
    const crypto::secret_key* root = get_pq_root_secret(keys);
    if (root == nullptr)
    {
      // audit CRIT-4: no root, no derivation. Never fall back to the spend key.
      MERROR("generate_pq_subaddress_keys: account has no post-quantum root secret");
      return false;
    }
    return crypto::pqc::pqc_kem_keygen_subaddress(reinterpret_cast<const uint8_t*>(root), sizeof(*root),
                                                  index.major, index.minor, out);
  }
  //-----------------------------------------------------------------
  bool generate_pq_identity_keys(const account_keys& keys, const subaddress_index& index,
                                 crypto::pqc::pq_dilithium_keys& out)
  {
    if (!keys.pq_dilithium)
      return false;
    if (index.is_zero())
    {
      out = *keys.pq_dilithium;
      return true;
    }
    const crypto::secret_key* root = get_pq_root_secret(keys);
    if (root == nullptr)
    {
      // audit CRIT-4: no root, no derivation. Never fall back to the spend key.
      MERROR("generate_pq_identity_keys: account has no post-quantum root secret");
      return false;
    }
    return crypto::pqc::pqc_dsa_keygen_subaddress(reinterpret_cast<const uint8_t*>(root), sizeof(*root),
                                                  index.major, index.minor, out);
  }
  //-----------------------------------------------------------------
  bool generate_pq_slh_keys(const account_keys& keys, const subaddress_index& index,
                            crypto::pqc::pq_slh_keys& out)
  {
    // Spec 2f §3.2: every index, (0,0) included, is derived from the root; nothing is stored.
    if (!keys.pq_dilithium)
      return false;
    const crypto::secret_key* root = get_pq_root_secret(keys);
    if (root == nullptr)
    {
      // audit CRIT-4: no root, no derivation. Never fall back to the spend key.
      MERROR("generate_pq_slh_keys: account has no post-quantum root secret");
      return false;
    }
    return crypto::pqc::pqc_slh_keygen_subaddress(reinterpret_cast<const uint8_t*>(root), sizeof(*root),
                                                  index.major, index.minor, out);
  }
  //-----------------------------------------------------------------
  bool compute_pq_auth_commit(const account_keys& keys, const subaddress_index& index,
                              std::array<uint8_t, 32>& out)
  {
    crypto::pqc::pq_dilithium_keys id;
    if (!generate_pq_identity_keys(keys, index, id))
      return false;
    crypto::pqc::pq_slh_keys slh;
    if (!generate_pq_slh_keys(keys, index, slh))
    {
      memwipe(&id, sizeof(id));
      return false;
    }
    const bool ok = crypto::pqc::pqc_compute_auth_commit(::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER,
                                                         id.dilithium_pk, sizeof(id.dilithium_pk),
                                                         slh.slh_pk, sizeof(slh.slh_pk),
                                                         out.data());
    memwipe(&id, sizeof(id));
    memwipe(&slh, sizeof(slh));
    return ok;
  }
  //-----------------------------------------------------------------
  bool get_pq_auth_commit(const account_keys& keys, const subaddress_index& index,
                          std::array<uint8_t, 32>& out)
  {
    // (0,0): the value published in the primary address, set by refresh_pq_primary_auth_commit
    // from these same keys. Reading it avoids a ~75 ms SLH-DSA keygen, and works while the
    // secrets are encrypted in memory.
    if (index.is_zero() && keys.m_account_address.pq_auth_commit)
    {
      out = *keys.m_account_address.pq_auth_commit;
      return true;
    }
    return compute_pq_auth_commit(keys, index, out);
  }
  //-----------------------------------------------------------------
  bool get_pq_subaddress(const account_keys& keys, const subaddress_index& index,
                         account_public_address& out)
  {
    if (!keys.pq_keys || !keys.m_account_address.is_pq())
      return false;
    if (index.is_zero())
    {
      out = keys.m_account_address;
      return true;
    }
    crypto::pqc::pq_stealth_keys sk;
    if (!generate_pq_subaddress_keys(keys, index, sk))
      return false;
    std::array<uint8_t, 32> commit{};
    if (!get_pq_auth_commit(keys, index, commit))
    {
      memwipe(&sk, sizeof(sk));
      return false;
    }
    out = keys.get_device().get_subaddress(keys, index);
    std::array<uint8_t, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES> kpk{};
    memcpy(kpk.data(), sk.kyber_pk, crypto::pqc::ML_KEM_1024_PUBLIC_KEY_BYTES);
    out.pq_kyber_pk = kpk;
    out.pq_auth_commit = commit;
    out.pq_auth_ver = ::config::CRYPTONOTE_PQ_ADDRESS_AUTH_VER;
    memwipe(&sk, sizeof(sk));
    return true;
  }
  //-----------------------------------------------------------------
  std::string account_base::get_public_address_str(network_type nettype) const
  {
    //TODO: change this code into base 58
    return get_account_address_as_str(nettype, false, m_keys.m_account_address);
  }
  //-----------------------------------------------------------------
  std::string account_base::get_public_integrated_address_str(const crypto::hash8 &payment_id, network_type nettype) const
  {
    //TODO: change this code into base 58
    return get_account_integrated_address_as_str(nettype, m_keys.m_account_address, payment_id);
  }
  //-----------------------------------------------------------------
}
