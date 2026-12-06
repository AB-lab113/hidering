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
//      the spend key and the BQ secrets); the keys file on disk is unchanged. After background
//      sync, a rewritten keys file holds the original secrets.
//   5. A BQ payment received DURING background sync is found when it stops (same 4
//      configurations): detecting it needs the BQ secrets, which the wallet does not hold
//      then, so the tx must be kept for the replay at stop. The keep decision uses the view
//      key only (the selection-tag gate). A classic wallet keeps no BQ tx it is not paid by.
//   6. The same through a separate background wallet (custom password, its own process): the
//      BQ payment it saw is found when the main wallet opens and replays its cache.
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <numeric>
#include <string>

#include <boost/filesystem.hpp>

#include "crypto/crypto.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_config.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "ringct/rctOps.h"
#include "wallet/wallet2.h"

using namespace cryptonote;

class wallet_accessor_test
{
public:
  static void scan(tools::wallet2 &w, const transaction &tx, uint64_t height)
  {
    std::vector<uint64_t> o_indices(tx.vout.size());
    std::iota(o_indices.begin(), o_indices.end(), height * 100);
    w.process_new_transaction(get_transaction_hash(tx), tx, o_indices, height, HF_VERSION_PQ, 0,
                              false, false, false, tools::wallet2::tx_cache_data{}, nullptr, true);
  }
  static bool kept(const tools::wallet2 &w, const crypto::hash &txid)
  { return w.m_background_sync_data.txs.count(txid) != 0; }
  // A real refresh sets this; without it the replay at stop is skipped as "not synced yet".
  static void first_refresh_done(tools::wallet2 &w) { w.m_background_sync_data.first_refresh_done = true; }
  // Stand-in block hashes up to `n`, so that background sync starts at that height.
  static void grow_chain(tools::wallet2 &w, uint64_t n) { while (w.m_blockchain.size() < n) w.m_blockchain.push_back(crypto::hash{}); }
};

namespace
{
  std::string g_dir;
  const char *PW = "pw";
  const char *BG_PW = "background-pw";

  const uint64_t HRG = 1000000000000ull;

  std::string path_of(const std::string &n) { return g_dir + "/" + n; }

  // A spendable source owned by `sender`, for construct_tx (same helper as pq_auth_binding_test).
  tx_source_entry owned_source(const account_keys &sender, uint64_t amount)
  {
    keypair txkey = keypair::generate(hw::get_device("default"));
    crypto::key_derivation der;
    crypto::generate_key_derivation(sender.m_account_address.m_view_public_key, txkey.sec, der);
    crypto::public_key P;
    crypto::derive_public_key(der, 0, sender.m_account_address.m_spend_public_key, P);
    tx_source_entry src;
    src.amount = amount; src.rct = true; src.mask = rct::skGen(); src.real_output = 7;
    for (size_t n = 0; n < 16; ++n)
    {
      tx_source_entry::output_entry oe;
      oe.first = 1000 + n;
      if (n == src.real_output) { oe.second.dest = rct::pk2rct(P); oe.second.mask = rct::commit(amount, src.mask); }
      else { oe.second.dest = rct::pkGen(); oe.second.mask = rct::pkGen(); }
      src.outputs.push_back(oe);
    }
    src.real_out_tx_key = txkey.pub;
    src.real_output_in_tx_index = 0;
    return src;
  }

  // A payment of 1 HRG to the BQ primary address and 2 HRG to the BQ subaddress (0,1).
  bool pay_bq(const account_public_address &primary, const account_public_address &sub01, transaction &tx)
  {
    account_base sender; sender.generate();
    crypto::secret_key tx_key;
    std::vector<crypto::secret_key> additional;
    const rct::RCTConfig cfg{rct::RangeProofPaddedBulletproof, 4};
    std::unordered_map<crypto::public_key, subaddress_index> subaddrs{{sender.get_keys().m_account_address.m_spend_public_key, {0, 0}}};
    std::vector<tx_source_entry> sources{owned_source(sender.get_keys(), 5 * HRG)};
    std::vector<tx_destination_entry> dests{tx_destination_entry(1 * HRG, primary, false), tx_destination_entry(2 * HRG, sub01, true)};
    return construct_tx_and_get_tx_key(sender.get_keys(), subaddrs, sources, dests,
                                       boost::none, {}, tx, tx_key, additional, true, cfg, true, HF_VERSION_PQ);
  }

  // The wallet holds exactly the two BQ outputs of `pay`, for 1 and 2 HRG.
  bool holds_the_bq_payment(const tools::wallet2 &w, const transaction &pay, std::string &why)
  {
    tools::wallet2::transfer_container t;
    w.get_transfers(t);
    const crypto::hash txid = get_transaction_hash(pay);
    uint64_t sum = 0; size_t n = 0;
    for (const auto &td : t)
      if (td.m_txid == txid) { sum += td.amount(); ++n; }
    if (n != 2 || sum != 3 * HRG)
    { why = std::to_string(n) + " of the 2 BQ outputs found (" + std::to_string(sum) + " atomic units)"; return false; }
    return true;
  }

  // A transparent BQ spend of the output (key, amount, global index), made by another copy of
  // the wallet. Unsigned: the wallet scanner reads only the revealed output key.
  transaction bq_spend_of(const crypto::public_key &out_key, uint64_t amount, uint64_t gidx)
  {
    transaction tx;
    tx.version = 2;
    tx.unlock_time = 0;
    txin_to_key_pq in;
    in.amount = amount;
    in.spent_output_index = gidx;
    in.real_output_key = out_key;
    tx.vin.push_back(in);
    tx_out o;
    o.amount = 0;
    txout_to_tagged_key tk;
    tk.key = rct::rct2pk(rct::pkGen());
    tk.view_tag.data = 0;
    o.target = tk;
    tx.vout.push_back(o);
    add_tx_pub_key_to_extra(tx, keypair::generate(hw::get_device("default")).pub);
    tx.rct_signatures.type = rct::RCTTypeNull;
    return tx;
  }

  // The output of `txid` worth `amount`: its key, global index and spent flag. false if absent.
  bool find_output(const tools::wallet2 &w, const crypto::hash &txid, uint64_t amount,
                   crypto::public_key &key, uint64_t &gidx, bool &spent)
  {
    tools::wallet2::transfer_container t;
    w.get_transfers(t);
    for (const auto &td : t)
      if (td.m_txid == txid && td.amount() == amount)
      { key = td.get_public_key(); gidx = td.m_global_output_index; spent = td.m_spent; return true; }
    return false;
  }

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

    // 5. a BQ payment received during background sync is found at stop
    g_stage = "BQ payment during background sync";
    {
      account_public_address primary{}, sub01{};
      {
        tools::wallet2 r(MAINNET, 1, true);
        r.load(wpath, PW);
        primary = r.get_account().get_keys().m_account_address;
        if (!get_pq_subaddress(r.get_account().get_keys(), {0, 1}, sub01))
        { printf("SETUP FAIL [%s]: BQ subaddress (0,1)\n", name); return false; }
      }
      transaction pay;
      if (!pay_bq(primary, sub01, pay)) { printf("SETUP FAIL [%s]: cannot build the BQ payment\n", name); return false; }
      w.start_background_sync();
      wallet_accessor_test::scan(w, pay, 50);
      const bool kept = wallet_accessor_test::kept(w, get_transaction_hash(pay));
      wallet_accessor_test::first_refresh_done(w);
      w.stop_background_sync(PW, crypto::null_skey);
      if (!kept)
      { printf("FAIL [%s]: a BQ payment received during background sync is not kept for the replay\n", name); ok = false; }
      if (!holds_the_bq_payment(w, pay, why))
      { printf("FAIL [%s]: BQ payment received during background sync, after stop: %s\n", name, why.c_str()); ok = false; }
      else
        printf("PASS [%s]: a BQ payment received during background sync is found when it stops\n", name);

      // 5c. a BQ payment to SOMEONE ELSE: kept only when the fingerprint table is incomplete
      // (the selection-tag gate needs it). Unattended, the table was built at load: it must not
      // be kept. With the keys encrypted in memory the table may be incomplete: reported only.
      {
        account_public_address op{}, os{};
        {
          tools::wallet2 other(MAINNET, 1, true);
          other.set_seed_language("English");
          other.generate("", PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
          op = other.get_account().get_keys().m_account_address;
          get_pq_subaddress(other.get_account().get_keys(), {0, 1}, os);
        }
        transaction foreign;
        pay_bq(op, os, foreign);
        wallet_accessor_test::grow_chain(w, 55);   // start above scenario 5's payment
        w.start_background_sync();
        wallet_accessor_test::scan(w, foreign, 56);
        const bool kept_foreign = wallet_accessor_test::kept(w, get_transaction_hash(foreign));
        wallet_accessor_test::first_refresh_done(w);
        w.stop_background_sync(PW, crypto::null_skey);
        if (unattended && kept_foreign)
        { printf("FAIL [%s]: a BQ payment to another wallet was kept (tag gate not applied)\n", name); ok = false; }
        else
          printf("%s [%s]: a BQ payment to another wallet is %s\n", unattended ? "PASS" : "INFO", name,
                 kept_foreign ? "kept (fingerprint table incomplete: kept for the replay to sort out)" : "not kept (tag gate)");
      }

      // 7. BQ spends made by another copy of the wallet during background sync: of an output
      // known before (7a), and of an output received during the same sync (7b).
      g_stage = "BQ spends during background sync";
      crypto::public_key k1; uint64_t g1 = 0; bool s1 = false;
      if (!find_output(w, get_transaction_hash(pay), 1 * HRG, k1, g1, s1))
      { printf("SETUP FAIL [%s]: the BQ output of scenario 5 is missing\n", name); return false; }
      transaction pay2;
      if (!pay_bq(primary, sub01, pay2)) { printf("SETUP FAIL [%s]: cannot build the second BQ payment\n", name); return false; }
      // pay2's 1-HRG output: the key the spend reveals, read from a wallet that scans it normally.
      crypto::public_key k2; uint64_t g2 = 0; bool s2 = false;
      {
        tools::wallet2 r(MAINNET, 1, true);
        r.load(wpath, PW);
        wallet_accessor_test::scan(r, pay2, 61);
        if (!find_output(r, get_transaction_hash(pay2), 1 * HRG, k2, g2, s2))
        { printf("SETUP FAIL [%s]: cannot locate the second BQ payment's output\n", name); return false; }
      }
      const transaction spend1 = bq_spend_of(k1, 1 * HRG, g1);
      const transaction spend2 = bq_spend_of(k2, 1 * HRG, g2);
      wallet_accessor_test::grow_chain(w, 55);
      w.start_background_sync();
      wallet_accessor_test::scan(w, spend1, 60);
      wallet_accessor_test::scan(w, pay2, 61);
      wallet_accessor_test::scan(w, spend2, 62);
      const bool kept1 = wallet_accessor_test::kept(w, get_transaction_hash(spend1));
      const bool kept2 = wallet_accessor_test::kept(w, get_transaction_hash(spend2));
      wallet_accessor_test::first_refresh_done(w);
      w.stop_background_sync(PW, crypto::null_skey);
      const bool f1 = find_output(w, get_transaction_hash(pay), 1 * HRG, k1, g1, s1);
      const bool f2 = find_output(w, get_transaction_hash(pay2), 1 * HRG, k2, g2, s2);
      if (kept1 && kept2 && f1 && s1 && f2 && s2)
        printf("PASS [%s]: BQ spends made during background sync are seen when it stops (output known before, and received during)\n", name);
      else
      { printf("FAIL [%s]: BQ spends during background sync: known output kept %d spent %d; output received during sync kept %d found %d spent %d\n",
               name, (int)kept1, (int)(f1 && s1), (int)kept2, (int)f2, (int)(f2 && s2)); ok = false; }
    }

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

  // 5a. control: the same kind of payment, scanned without background sync, is found
  try
  {
    const std::string cpath = path_of("control");
    for (const char *ext : {"", ".keys", ".address.txt"})
      boost::filesystem::remove(cpath + ext);
    tools::wallet2 w(MAINNET, 1, true);
    w.set_seed_language("English");
    w.generate(cpath, PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
    account_public_address sub01{};
    get_pq_subaddress(w.get_account().get_keys(), {0, 1}, sub01);
    transaction pay;
    pay_bq(w.get_account().get_keys().m_account_address, sub01, pay);
    wallet_accessor_test::scan(w, pay, 50);
    std::string why;
    if (holds_the_bq_payment(w, pay, why))
      printf("PASS: control — the same BQ payment scanned without background sync is found\n");
    else
    { printf("FAIL: control — BQ payment without background sync: %s\n", why.c_str()); ok = false; }
    crypto::public_key k; uint64_t gi = 0; bool sp = false;
    if (find_output(w, get_transaction_hash(pay), 1 * HRG, k, gi, sp))
      wallet_accessor_test::scan(w, bq_spend_of(k, 1 * HRG, gi), 51);
    if (find_output(w, get_transaction_hash(pay), 1 * HRG, k, gi, sp) && sp)
      printf("PASS: control — the same kind of BQ spend scanned without background sync is seen\n");
    else
    { printf("FAIL: control — BQ spend without background sync not seen\n"); ok = false; }
  }
  catch (const std::exception &e) { printf("FAIL: control scenario: %s\n", e.what()); ok = false; }

  // 5b. a classic wallet, background syncing, keeps no BQ tx it is not paid by
  try
  {
    const std::string cpath = path_of("classic");
    for (const char *ext : {"", ".keys", ".address.txt"})
      boost::filesystem::remove(cpath + ext);
    account_public_address primary{}, sub01{};
    {
      tools::wallet2 bq(MAINNET, 1, true);
      bq.set_seed_language("English");
      bq.generate("", PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
      primary = bq.get_account().get_keys().m_account_address;
      get_pq_subaddress(bq.get_account().get_keys(), {0, 1}, sub01);
    }
    transaction pay;
    pay_bq(primary, sub01, pay);
    tools::wallet2 c(MAINNET, 1, true);
    c.set_seed_language("English");
    c.generate(cpath, PW, crypto::secret_key(), false, false, false, false /*classic*/, nullptr);
    c.setup_background_sync(tools::wallet2::BackgroundSyncReusePassword, PW, boost::none);
    c.start_background_sync();
    wallet_accessor_test::scan(c, pay, 50);
    const bool kept = wallet_accessor_test::kept(c, get_transaction_hash(pay));
    c.stop_background_sync(PW, crypto::null_skey);
    if (!kept)
      printf("PASS: a classic wallet keeps no BQ tx during background sync\n");
    else
    { printf("FAIL: a classic wallet kept a BQ tx it is not paid by\n"); ok = false; }
  }
  catch (const std::exception &e) { printf("FAIL: classic wallet scenario: %s\n", e.what()); ok = false; }

  // 6. a separate background wallet (custom password) sees a BQ payment; the main wallet finds
  // it when it opens and replays the background cache
  try
  {
    const std::string wpath = path_of("separate");
    for (const char *ext : {"", ".keys", ".address.txt", ".background", ".background.keys", ".background.address.txt"})
      boost::filesystem::remove(wpath + ext);
    account_public_address primary{}, sub01{};
    {
      tools::wallet2 g(MAINNET, 1, true);
      g.set_seed_language("English");
      g.generate(wpath, PW, crypto::secret_key(), false, false, false, true /*use_pq*/, nullptr);
      primary = g.get_account().get_keys().m_account_address;
      get_pq_subaddress(g.get_account().get_keys(), {0, 1}, sub01);
      g.setup_background_sync(tools::wallet2::BackgroundSyncCustomPassword, PW, epee::wipeable_string(BG_PW));
      g.store();
    }
    transaction pay;
    pay_bq(primary, sub01, pay);
    // The key of its 1-HRG output, read from a wallet that scans it normally (not stored).
    crypto::public_key k; uint64_t gi = 0; bool sp = false;
    {
      tools::wallet2 r(MAINNET, 1, true);
      r.load(wpath, PW);
      wallet_accessor_test::scan(r, pay, 50);
      if (!find_output(r, get_transaction_hash(pay), 1 * HRG, k, gi, sp))
        throw std::runtime_error("cannot locate the BQ payment's output");
    }
    const transaction spend = bq_spend_of(k, 1 * HRG, gi);
    bool kept = false, kept_spend = false;
    {
      tools::wallet2 bw(MAINNET, 1, true);
      bw.load(tools::wallet2::make_background_wallet_file_name(wpath), BG_PW);
      wallet_accessor_test::scan(bw, pay, 50);
      wallet_accessor_test::scan(bw, spend, 51);
      kept = wallet_accessor_test::kept(bw, get_transaction_hash(pay));
      kept_spend = wallet_accessor_test::kept(bw, get_transaction_hash(spend));
      wallet_accessor_test::first_refresh_done(bw);
      bw.store();
    }
    tools::wallet2 mw(MAINNET, 1, true);
    mw.load(wpath, PW);
    std::string why;
    if (!kept)
    { printf("FAIL: the separate background wallet did not keep the BQ payment\n"); ok = false; }
    if (holds_the_bq_payment(mw, pay, why))
      printf("PASS: a BQ payment seen by a separate background wallet is found when the main wallet opens\n");
    else
    { printf("FAIL: BQ payment seen by a separate background wallet, main wallet: %s\n", why.c_str()); ok = false; }
    const bool found = find_output(mw, get_transaction_hash(pay), 1 * HRG, k, gi, sp);
    if (kept_spend && found && sp)
      printf("PASS: its spend, seen by the same background wallet, is seen when the main wallet opens\n");
    else
    { printf("FAIL: BQ spend seen by a separate background wallet: kept %d, output spent in the main wallet %d\n", (int)kept_spend, (int)(found && sp)); ok = false; }
  }
  catch (const std::exception &e) { printf("FAIL: separate background wallet scenario: %s\n", e.what()); ok = false; }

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
