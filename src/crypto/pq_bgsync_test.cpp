// HIDERING Phase 5 — post-quantum secrets and background sync (6 December 2026).
//
// Standalone, wallet-linked (tests/standalone/build_pq_test.sh). Takes a scratch directory.
//
// WHAT BACKGROUND SYNC PROMISES. wallet2::start_background_sync wipes the spend key from memory,
// so a wallet left syncing in the background holds no spend authority; stop_background_sync
// reads it back from the keys file with the password. A BQ wallet has a second spend authority:
// the post-quantum root and the ML-KEM / ML-DSA secret keys (spec 2e: the root is the last
// barrier against a quantum adversary who has recovered a BQ output's one-time key).
//
// WHAT IS CHECKED, for both background-sync types (wallet password reused, custom password) and
// both in-memory modes (keys encrypted in memory — the default — and unattended):
//   1. During background sync, no post-quantum secret is in memory.
//   2. After stop_background_sync, the secrets are back and IDENTICAL: same root, same ML-KEM
//      and ML-DSA secret keys (compared after decrypting the in-memory keys with the password),
//      same BQ address. With keys encrypted in memory this also catches a double-encryption:
//      stop used to re-encrypt every key after putting back only the spend key, which flipped
//      the still-encrypted BQ secrets to plaintext and garbled them at the next decrypt.
//   3. A wallet with BQ keys and no keys file refuses background sync: there would be nothing
//      to read the BQ secrets back from.
//   4. Rewriting the keys file during background sync is refused (it would be written without
//      the spend key and the BQ secrets); the keys file on disk is unchanged.
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>

#include <boost/filesystem.hpp>

#include "crypto/crypto.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "wallet/wallet2.h"

using namespace cryptonote;

namespace
{
  std::string g_dir;
  const char *PW = "pw";
  const char *BG_PW = "background-pw";

  std::string path_of(const std::string &n) { return g_dir + "/" + n; }

  struct pq_ref
  {
    crypto::secret_key spend, root;
    std::string bq_addr;
    std::vector<uint8_t> kem_sk, dsa_sk;
  };

  bool read_file(const std::string &path, std::string &out)
  {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
  }

  // The plaintext secrets, from an UNATTENDED load (no in-memory encryption).
  pq_ref reference(const std::string &wpath)
  {
    tools::wallet2 w(MAINNET, 1, true);
    w.load(wpath, PW);
    const account_keys &k = w.get_account().get_keys();
    pq_ref r;
    r.spend = k.m_spend_secret_key;
    r.root = *k.pq_root;
    r.bq_addr = get_pq_address_str(k, MAINNET);
    r.kem_sk.assign(k.pq_keys->kyber_sk, k.pq_keys->kyber_sk + sizeof(k.pq_keys->kyber_sk));
    r.dsa_sk.assign(k.pq_dilithium->dilithium_sk, k.pq_dilithium->dilithium_sk + sizeof(k.pq_dilithium->dilithium_sk));
    return r;
  }

  bool no_pq_secret(const account_keys &k)
  {
    return !k.pq_root && !k.pq_keys && !k.pq_dilithium;
  }

  // Compare the in-memory secrets with the reference. When the wallet keeps its keys encrypted
  // in memory, decrypt them with the password first (and re-encrypt after), exactly as a spend
  // would through wallet_keys_unlocker.
  bool same_as_reference(tools::wallet2 &w, const pq_ref &ref, bool encrypted_in_memory, std::string &why)
  {
    if (encrypted_in_memory) w.decrypt_keys(PW);
    const account_keys &k = w.get_account().get_keys();
    bool ok = true;
    if (!k.pq_root || !k.pq_keys || !k.pq_dilithium) { why = "BQ secrets missing"; ok = false; }
    else if (*k.pq_root != ref.root) { why = "PQ root differs"; ok = false; }
    else if (memcmp(k.pq_keys->kyber_sk, ref.kem_sk.data(), ref.kem_sk.size())) { why = "ML-KEM secret key differs"; ok = false; }
    else if (memcmp(k.pq_dilithium->dilithium_sk, ref.dsa_sk.data(), ref.dsa_sk.size())) { why = "ML-DSA secret key differs"; ok = false; }
    else if (k.m_spend_secret_key != ref.spend) { why = "spend key differs"; ok = false; }
    else if (get_pq_address_str(k, MAINNET) != ref.bq_addr) { why = "BQ address differs"; ok = false; }
    if (encrypted_in_memory) w.encrypt_keys(PW);
    return ok;
  }

  const char *g_stage = "";
  bool run_inner(const char *name, tools::wallet2::BackgroundSyncType type, bool unattended);
  bool run(const char *name, tools::wallet2::BackgroundSyncType type, bool unattended)
  {
    try { return run_inner(name, type, unattended); }
    catch (const std::exception &e) { printf("FAIL [%s]: exception at '%s': %s\n", name, g_stage, e.what()); return false; }
  }
  bool run_inner(const char *name, tools::wallet2::BackgroundSyncType type, bool unattended)
  {
    const std::string wpath = path_of(name);
    for (const char *ext : {"", ".keys", ".address.txt", ".background", ".background.keys", ".background.address.txt"})
      boost::filesystem::remove(wpath + ext);
    {
      tools::wallet2 g(MAINNET, 1, true);
      g.set_seed_language("English");
      g.generate(wpath, PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
      g.store();
    }
    g_stage = "reference load";
    const pq_ref ref = reference(wpath);

    g_stage = "load";
    tools::wallet2 w(MAINNET, 1, unattended);
    w.load(wpath, PW);
    const bool encrypted = w.is_key_encryption_enabled();
    if (encrypted == unattended) { printf("SETUP FAIL [%s]: in-memory encryption %d, unattended %d\n", name, (int)encrypted, (int)unattended); return false; }
    std::string why;
    g_stage = "compare before";
    if (!same_as_reference(w, ref, encrypted, why)) { printf("SETUP FAIL [%s]: before sync: %s\n", name, why.c_str()); return false; }

    g_stage = "setup_background_sync";
    if (type == tools::wallet2::BackgroundSyncCustomPassword)
      w.setup_background_sync(type, PW, epee::wipeable_string(BG_PW));
    else
      w.setup_background_sync(type, PW, boost::none);
    g_stage = "start";
    w.start_background_sync();

    bool ok = true;
    if (!no_pq_secret(w.get_account().get_keys()))
    { printf("FAIL [%s]: BQ secrets still in memory during background sync\n", name); ok = false; }

    g_stage = "stop";
    w.stop_background_sync(PW, crypto::null_skey);
    g_stage = "compare after";
    if (!same_as_reference(w, ref, encrypted, why))
    { printf("FAIL [%s]: after background sync: %s\n", name, why.c_str()); ok = false; }

    // And once more: the restore must survive a second cycle.
    g_stage = "second cycle";
    w.start_background_sync();
    w.stop_background_sync(PW, crypto::null_skey);
    if (!same_as_reference(w, ref, encrypted, why))
    { printf("FAIL [%s]: after a second background sync: %s\n", name, why.c_str()); ok = false; }

    // The keys file written AFTER background sync holds the same secrets: nothing garbled can
    // reach the disk.
    g_stage = "rewrite keys file";
    w.store_to("", PW, true /*force_rewrite_keys*/);
    const pq_ref reread = reference(wpath);
    if (reread.root != ref.root || reread.spend != ref.spend || reread.bq_addr != ref.bq_addr
        || reread.kem_sk != ref.kem_sk || reread.dsa_sk != ref.dsa_sk)
    { printf("FAIL [%s]: the keys file rewritten after background sync differs\n", name); ok = false; }

    if (ok)
      printf("PASS [%s]: no BQ secret in memory during background sync; identical secrets and BQ address after (twice); keys file rewritten intact\n", name);
    return ok;
  }
}

int main(int argc, char *argv[])
{
  if (argc < 2) { printf("usage: %s <scratch directory>\n", argv[0]); return 2; }
  g_dir = argv[1];
  setvbuf(stdout, nullptr, _IONBF, 0);
  boost::filesystem::create_directories(g_dir);
  mlog_configure("", false);
  mlog_set_log_level(0);

  bool ok = true;
  ok &= run("reuse-encrypted",  tools::wallet2::BackgroundSyncReusePassword,  false);
  ok &= run("custom-encrypted", tools::wallet2::BackgroundSyncCustomPassword, false);
  ok &= run("reuse-unattended", tools::wallet2::BackgroundSyncReusePassword,  true);
  ok &= run("custom-unattended", tools::wallet2::BackgroundSyncCustomPassword, true);

  // 3. no keys file: refused
  {
    tools::wallet2 w(MAINNET, 1, true);
    w.set_seed_language("English");
    w.generate("", PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
    bool refused = false;
    try
    {
      w.setup_background_sync(tools::wallet2::BackgroundSyncReusePassword, PW, boost::none);
      w.start_background_sync();
    }
    catch (const std::exception &) { refused = true; }
    const bool kept = (bool)w.get_account().get_keys().pq_root;
    if (refused && kept)
      printf("PASS: a BQ wallet without a keys file refuses background sync and keeps its BQ keys\n");
    else
    { printf("FAIL: a BQ wallet without a keys file: refused %d, BQ keys kept %d\n", (int)refused, (int)kept); ok = false; }
  }

  // 4. no keys-file rewrite during background sync
  {
    const std::string wpath = path_of("rewrite");
    for (const char *ext : {"", ".keys", ".address.txt", "-moved", "-moved.keys", "-moved.address.txt"})
      boost::filesystem::remove(wpath + ext);
    tools::wallet2 w(MAINNET, 1, true);
    w.set_seed_language("English");
    w.generate(wpath, PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
    w.store();
    std::string before, after;
    read_file(wpath + ".keys", before);
    w.setup_background_sync(tools::wallet2::BackgroundSyncReusePassword, PW, boost::none);
    read_file(wpath + ".keys", before);   // setup rewrites it once, legitimately
    w.start_background_sync();
    bool refused_force = false, refused_move = false;
    try { w.store_to("", PW, true /*force_rewrite_keys*/); } catch (const std::exception &) { refused_force = true; }
    try { w.store_to(wpath + "-moved", PW); } catch (const std::exception &) { refused_move = true; }
    read_file(wpath + ".keys", after);
    bool stopped = true;
    try { w.stop_background_sync(PW, crypto::null_skey); }
    catch (const std::exception &e) { stopped = false; printf("    stop_background_sync then failed: %s\n", e.what()); }
    if (refused_force && refused_move && stopped && before == after && !boost::filesystem::exists(wpath + "-moved.keys"))
      printf("PASS: the keys file cannot be rewritten during background sync, and is unchanged\n");
    else
    { printf("FAIL: keys-file rewrite during background sync: refused force %d, refused move %d, unchanged %d, stop ok %d\n",
             (int)refused_force, (int)refused_move, (int)(before == after), (int)stopped); ok = false; }
  }

  printf("\nRESULT: %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
