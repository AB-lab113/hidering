// HIDERING Phase 5 — decision A (5 December 2026): watch-only and background key files of a BQ
// wallet carry NO post-quantum secret.
//
// Standalone, wallet-linked (tests/standalone/build_pq_test.sh). Takes a scratch directory.
//
// WHY. Spending a BQ output needs two keys: the Ed25519 one-time secret x' (check d2) and the
// post-quantum identity keys, all derived from the PQ root (checks c, d, d'). A watch-only or
// background file never had the spend key, so classically it could not spend. But a quantum
// adversary recovers x' from the public output key with Shor (spec 2e §3.3), and then the PQ root
// is the ONLY barrier left. get_keys_file_data used to drop the spend key and nothing else, so
// these files — meant for a less trusted machine — held the root. They gained nothing from it:
// such a wallet cannot detect BQ outputs at all (pq_secrets_usable needs the spend key).
//
// WHAT IS CHECKED.
//   1. The watch-only keys file, decrypted by hand: its account blob has no PQ root, no ML-KEM
//      and no ML-DSA blob. (Checked on the FILE, not only after loading: the file is the threat.)
//   2. The background keys file (custom background password), decrypted the same way: same.
//   3. Loading the watch-only file: no PQ key in memory, no BQ address; the classic address and
//      view key are those of the original wallet.
//   4. A watch-only file written by an EARLIER build (forged here: the full keys file with its
//      watch_only flag set) still carries the secrets on disk; loading it drops them in memory.
//   5. Control: the full wallet itself still reloads with its root and the same BQ address.
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>

#include <boost/filesystem.hpp>

#include "crypto/chacha.h"
#include "crypto/crypto.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "rapidjson/document.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/writer.h"
#include "serialization/binary_utils.h"
#include "storages/portable_storage_template_helper.h"
#include "wallet/wallet2.h"

namespace tools
{
  // wallet2.cpp, external linkage, not in the header: the key of a background keys file.
  void get_custom_background_key(const epee::wipeable_string &password, crypto::chacha_key &custom_background_key, const uint64_t kdf_rounds);
}

using namespace cryptonote;

namespace
{
  std::string g_dir;
  const char *PW = "pw";
  const char *BG_PW = "background-pw";
  const uint64_t KDF_ROUNDS = 1;   // wallet2(MAINNET, 1, true)

  std::string path_of(const std::string &n) { return g_dir + "/" + n; }

  bool read_file(const std::string &path, std::string &out)
  {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
  }

  // The JSON inside a keys file, decrypted with `key`.
  bool decrypt_keys_file(const std::string &path, const crypto::chacha_key &key, std::string &json_out,
                         tools::wallet2::keys_file_data *kfd_out = nullptr)
  {
    std::string buf;
    if (!read_file(path, buf)) return false;
    tools::wallet2::keys_file_data kfd;
    if (!::serialization::parse_binary(buf, kfd)) return false;
    json_out.resize(kfd.account_data.size());
    crypto::chacha20(kfd.account_data.data(), kfd.account_data.size(), key, kfd.iv, &json_out[0]);
    if (kfd_out) *kfd_out = kfd;
    return true;
  }

  // The account blob of a decrypted keys file. Its secret keys are still encrypted, but which
  // optional fields are present (pq_keys, pq_dilithium, pq_root) is visible.
  bool account_of(const std::string &json, account_base &acc, int &watch_only)
  {
    rapidjson::Document d;
    if (d.Parse(json.c_str()).HasParseError() || !d.IsObject() || !d.HasMember("key_data")) return false;
    watch_only = d.HasMember("watch_only") ? d["watch_only"].GetInt() : -1;
    const std::string key_data(d["key_data"].GetString(), d["key_data"].GetStringLength());
    return epee::serialization::load_t_from_binary(acc, key_data);
  }

  bool has_no_pq(const account_keys &k, const char *what)
  {
    if (k.pq_root || k.pq_keys || k.pq_dilithium || k.m_account_address.is_pq() || k.m_account_address.pq_auth_commit)
    {
      printf("FAIL: %s still holds post-quantum material (root %d, ML-KEM %d, ML-DSA %d, BQ address %d)\n", what,
             (int)(bool)k.pq_root, (int)(bool)k.pq_keys, (int)(bool)k.pq_dilithium, (int)k.m_account_address.is_pq());
      return false;
    }
    return true;
  }
}

int main(int argc, char *argv[])
{
  if (argc < 2) { printf("usage: %s <scratch directory>\n", argv[0]); return 2; }
  g_dir = argv[1];
  boost::filesystem::create_directories(g_dir);
  mlog_configure("", false);
  mlog_set_log_level(0);

  bool ok = true;
  const std::string wpath = path_of("bq");
  std::string classic_addr, bq_addr;
  crypto::secret_key view_sk;
  crypto::chacha_key pw_key;
  crypto::generate_chacha_key(PW, strlen(PW), pw_key, KDF_ROUNDS);

  // ---- the BQ wallet, its watch-only file and its background keys file ------------------------
  {
    tools::wallet2 w(MAINNET, KDF_ROUNDS, true);
    w.set_seed_language("English");
    w.generate(wpath, PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
    const account_keys &k = w.get_account().get_keys();
    if (!k.pq_root || !k.pq_keys || !k.pq_dilithium) { printf("SETUP FAIL: not a BQ wallet\n"); return 2; }
    classic_addr = w.get_account().get_public_address_str(MAINNET);
    bq_addr = get_pq_address_str(k, MAINNET);
    view_sk = k.m_view_secret_key;
    if (bq_addr.empty()) { printf("SETUP FAIL: no BQ address\n"); return 2; }
    w.store();

    std::string wo_keys;
    w.write_watch_only_wallet(wpath, PW, wo_keys);
    w.setup_background_sync(tools::wallet2::BackgroundSyncCustomPassword, PW, epee::wipeable_string(BG_PW));
  }

  // 1. the watch-only FILE
  {
    std::string json; account_base acc; int wo = -1;
    if (!decrypt_keys_file(wpath + "-watchonly.keys", pw_key, json) || !account_of(json, acc, wo))
    { printf("FAIL: cannot decrypt the watch-only keys file\n"); ok = false; }
    else if (wo != 1)
    { printf("FAIL: the watch-only keys file is not flagged watch-only (%d)\n", wo); ok = false; }
    else if (has_no_pq(acc.get_keys(), "the watch-only keys FILE"))
      printf("PASS: the watch-only keys file holds no PQ root, no ML-KEM and no ML-DSA key\n");
    else
      ok = false;
  }

  // 2. the background keys FILE
  {
    crypto::chacha_key bg_key;
    tools::get_custom_background_key(epee::wipeable_string(BG_PW), bg_key, KDF_ROUNDS);
    std::string json; account_base acc; int wo = -1;
    const std::string bg_file = tools::wallet2::make_background_keys_file_name(wpath);
    if (!decrypt_keys_file(bg_file, bg_key, json) || !account_of(json, acc, wo))
    { printf("FAIL: cannot decrypt the background keys file %s\n", bg_file.c_str()); ok = false; }
    else if (has_no_pq(acc.get_keys(), "the background keys FILE"))
      printf("PASS: the background keys file holds no PQ root, no ML-KEM and no ML-DSA key\n");
    else
      ok = false;
  }

  // 3. loading the watch-only wallet
  {
    tools::wallet2 wo(MAINNET, KDF_ROUNDS, true);
    wo.load(wpath + "-watchonly", PW);
    const account_keys &k = wo.get_account().get_keys();
    bool good = wo.watch_only() && has_no_pq(k, "the loaded watch-only wallet");
    good = good && get_pq_address_str(k, MAINNET).empty();
    good = good && wo.get_account().get_public_address_str(MAINNET) == classic_addr;
    good = good && k.m_view_secret_key == view_sk;
    if (good)
      printf("PASS: the watch-only wallet loads as a classic watch-only: same B... address and view key, no BQ\n");
    else
    { printf("FAIL: the loaded watch-only wallet is not what it should be\n"); ok = false; }
  }

  // 4. a watch-only file from an EARLIER build: forge one from the full keys file
  {
    std::string json; tools::wallet2::keys_file_data kfd;
    rapidjson::Document d;
    if (!decrypt_keys_file(wpath + ".keys", pw_key, json, &kfd) || d.Parse(json.c_str()).HasParseError() || !d.HasMember("watch_only"))
    { printf("FAIL: cannot decrypt the full keys file\n"); ok = false; }
    else
    {
      account_base before; int unused = -1;
      account_of(json, before, unused);
      d["watch_only"].SetInt(1);
      rapidjson::StringBuffer sb;
      rapidjson::Writer<rapidjson::StringBuffer> wr(sb);
      d.Accept(wr);
      const std::string forged_json(sb.GetString(), sb.GetSize());
      kfd.account_data.resize(forged_json.size());
      crypto::chacha20(forged_json.data(), forged_json.size(), pw_key, kfd.iv, &kfd.account_data[0]);
      std::string out;
      ::serialization::dump_binary(kfd, out);
      std::ofstream(path_of("legacy-watchonly.keys"), std::ios::binary | std::ios::trunc) << out;

      tools::wallet2 lw(MAINNET, KDF_ROUNDS, true);
      lw.load(path_of("legacy-watchonly"), PW);
      if (!before.get_keys().pq_root)
      { printf("FAIL: test setup — the forged legacy file should carry the PQ root\n"); ok = false; }
      else if (lw.watch_only() && has_no_pq(lw.get_account().get_keys(), "a loaded legacy watch-only wallet"))
        printf("PASS: a watch-only file from an earlier build still carries the PQ secrets on disk; loading it drops them\n");
      else
      { printf("FAIL: a legacy watch-only file keeps its PQ secrets once loaded\n"); ok = false; }
    }
  }

  // 5. control: the full wallet is untouched
  {
    tools::wallet2 full(MAINNET, KDF_ROUNDS, true);
    full.load(wpath, PW);
    const account_keys &k = full.get_account().get_keys();
    if (full.watch_only() || !k.pq_root || !k.pq_keys || !k.pq_dilithium || get_pq_address_str(k, MAINNET) != bq_addr)
    { printf("FAIL: the full BQ wallet lost something\n"); ok = false; }
    else
      printf("PASS: control — the full wallet still reloads with its PQ root and the same BQ address\n");
  }

  printf("\nRESULT: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
