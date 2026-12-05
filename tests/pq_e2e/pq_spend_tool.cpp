// HIDERING Phase 5 — regtest test helper for the P3-CRIT-1 / P3-HAUT-1 cases of tests/pq_e2e.
// NEVER for a real wallet: it is built with the tests, takes a throwaway regtest wallet with an
// empty password, and prints no secret.
//
// An honest wallet never builds the two transactions this tool builds, which is why the e2e
// needs it to reach the consensus rules directly:
//
//   info   list the BQ outputs of the wallet: global index, amount, height, spent flag.
//   ring   spend one BQ output of the wallet through the CLASSIC path: a CLSAG ring of 32 whose
//          real member is the BQ output P' = x'*G. The owner knows x' = x + t (x the usual
//          one-time secret, t the BQ tweak derived from the ML-KEM shared secret), so it can
//          sign — and so can anyone who recovers x' from P' with Shor. Before the P3-CRIT-1 fix
//          the network accepts this spend, and ALSO the post-quantum spend of the same output:
//          the two paths inscribe different key images.
//   pq     spend one BQ output of the wallet through the post-quantum path (txin_to_key_pq) at
//          once, whatever its age. Before the P3-HAUT-1 fix nothing enforces the minimum spend
//          age on that path.
//          With --tamper <what> (spec 2f), the honest spend is altered after signing, to reach
//          one consensus rule of the hybrid authorisation at a time:
//            mldsa    one byte of the ML-DSA-87 signature flipped: only SLH-DSA valid -> (d)
//            slh      one byte of the SLH-DSA signature flipped: only ML-DSA valid -> (d')
//            slh-key  the SLH-DSA key of another subaddress of the wallet -> (c)
//            type02   the input's auth_type byte set to 0x02 (ML-DSA-87 alone, retired) -> parse
//
// The transaction is submitted to the daemon (send_raw_transaction) and the daemon's verdict is
// printed as one line:  RESULT accepted txid=<hash>   or   RESULT rejected <reason and flags>.
//
// Usage: hrg_pq_spend_tool info --wallet <file>
//        hrg_pq_spend_tool ring --wallet <file> --gidx <n> --daemon <host:port> --dest <B... address>
//        hrg_pq_spend_tool pq   --wallet <file> --gidx <n> --daemon <host:port> --dest <B... address>
//                               [--tamper mldsa|slh|slh-key|type02]
// Exit:  0 = the command ran (for ring/pq: whatever the daemon decided, see RESULT)
//        2 = bench problem (bad arguments, wallet or daemon unusable)

#include <iostream>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "crypto/crypto.h"
#include "crypto/pqc.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "net/http.h"
#include "ringct/rctOps.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "storages/http_abstract_invoke.h"
#include "string_tools.h"
#include "wallet/wallet2.h"

namespace
{
  [[noreturn]] void bench(const std::string &msg)
  {
    std::cout << "BENCH: " << msg << std::endl;
    std::exit(2);
  }

  constexpr uint64_t RING_SIZE = 32;   // consensus floor and wallet default (HIDERING)
  constexpr size_t SLH_DSA_256S_SIG_TAMPER_AT = 20000; // a byte inside the SLH-DSA signature
}

// wallet2 declares `friend class ::wallet_accessor_test;` for tests: this class gives the tool the
// private members it needs (m_transfers, m_subaddresses, recover_pq_spend_secret).
class wallet_accessor_test
{
public:
  static const tools::wallet2::transfer_container &transfers(const tools::wallet2 &w) { return w.m_transfers; }
  static const std::unordered_map<crypto::public_key, cryptonote::subaddress_index> &subaddresses(const tools::wallet2 &w) { return w.m_subaddresses; }
  static bool recover_ss(const tools::wallet2 &w, const tools::wallet2::transfer_details &td, crypto::pqc::kyber_shared_secret &ss)
  {
    return w.recover_pq_spend_secret(td, ss, nullptr);
  }
};

namespace
{
  struct daemon_t
  {
    epee::net_utils::http::http_simple_client http;
    explicit daemon_t(const std::string &address)
    {
      if (!http.set_server(address, boost::none, epee::net_utils::ssl_support_t::e_ssl_support_disabled))
        bench("bad daemon address " + address);
    }
    template<typename Req, typename Res> void json(const std::string &uri, const Req &req, Res &res)
    {
      if (!epee::net_utils::invoke_http_json(uri, req, res, http, std::chrono::seconds(120)))
        bench("daemon call failed: " + uri);
    }
    template<typename Req, typename Res> void json_rpc(const std::string &method, const Req &req, Res &res)
    {
      if (!epee::net_utils::invoke_http_json_rpc("/json_rpc", method, req, res, http, std::chrono::seconds(120)))
        bench("daemon call failed: " + method);
    }
  };

  // Every BQ output of the wallet: the wallet can recover the ML-KEM shared secret of its output.
  struct bq_output
  {
    size_t td_index;
    crypto::pqc::kyber_shared_secret ss;
  };

  bool find_bq(const tools::wallet2 &w, uint64_t gidx, bq_output &out)
  {
    const auto &tds = wallet_accessor_test::transfers(w);
    for (size_t i = 0; i < tds.size(); ++i)
    {
      if (tds[i].m_global_output_index != gidx || !tds[i].is_rct())
        continue;
      crypto::pqc::kyber_shared_secret ss;
      if (!wallet_accessor_test::recover_ss(w, tds[i], ss))
        return false;
      out.td_index = i;
      out.ss = ss;
      memwipe(&ss, sizeof(ss));
      return true;
    }
    return false;
  }

  // 31 decoys from the daemon's RingCT bucket, all reported unlocked and at least 10 blocks deep
  // (consensus rejects a ring whose newest member is younger), none equal to the real one.
  void pick_ring(daemon_t &d, uint64_t real_gidx, const crypto::public_key &real_key,
                 cryptonote::tx_source_entry &src)
  {
    cryptonote::COMMAND_RPC_GET_HEIGHT::request htreq{};
    cryptonote::COMMAND_RPC_GET_HEIGHT::response htres{};
    d.json("/get_height", htreq, htres);
    const uint64_t chain_height = htres.height;
    cryptonote::COMMAND_RPC_GET_OUTPUT_HISTOGRAM::request hreq{};
    cryptonote::COMMAND_RPC_GET_OUTPUT_HISTOGRAM::response hres{};
    hreq.amounts = {0};
    hreq.unlocked = false;
    hreq.min_count = 0;
    hreq.max_count = 0;
    hreq.recent_cutoff = 0;
    d.json_rpc("get_output_histogram", hreq, hres);
    if (hres.histogram.empty() || hres.histogram[0].total_instances < RING_SIZE * 2)
      bench("not enough RingCT outputs on chain for a ring of 32");
    const uint64_t n_outs = hres.histogram[0].total_instances;

    std::mt19937_64 rng(std::random_device{}());
    std::set<uint64_t> wanted;
    std::vector<std::pair<uint64_t, rct::ctkey>> picked;
    for (int attempt = 0; attempt < 20 && picked.size() < RING_SIZE - 1; ++attempt)
    {
      cryptonote::COMMAND_RPC_GET_OUTPUTS::request oreq{};
      cryptonote::COMMAND_RPC_GET_OUTPUTS::response ores{};
      oreq.get_txid = false;
      std::vector<uint64_t> asked;
      while (asked.size() < 64)
      {
        const uint64_t i = rng() % n_outs;
        if (i == real_gidx || wanted.count(i))
          continue;
        wanted.insert(i);
        asked.push_back(i);
        oreq.outputs.push_back({0, i});
      }
      d.json("/get_outs", oreq, ores);
      if (ores.status != CORE_RPC_STATUS_OK || ores.outs.size() != asked.size())
        bench("get_outs failed");
      for (size_t k = 0; k < asked.size() && picked.size() < RING_SIZE - 1; ++k)
      {
        if (!ores.outs[k].unlocked || ores.outs[k].height + CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE > chain_height)
          continue;
        crypto::public_key key;
        rct::key mask;
        if (!epee::string_tools::hex_to_pod(ores.outs[k].key, key) || !epee::string_tools::hex_to_pod(ores.outs[k].mask, mask))
          bench("get_outs returned bad hex");
        picked.push_back({asked[k], rct::ctkey{rct::pk2rct(key), mask}});
      }
    }
    if (picked.size() < RING_SIZE - 1)
      bench("could not find 31 unlocked decoys");

    // the real member, as stored on chain (its key must be the wallet's)
    cryptonote::COMMAND_RPC_GET_OUTPUTS::request oreq{};
    cryptonote::COMMAND_RPC_GET_OUTPUTS::response ores{};
    oreq.get_txid = false;
    oreq.outputs.push_back({0, real_gidx});
    d.json("/get_outs", oreq, ores);
    if (ores.status != CORE_RPC_STATUS_OK || ores.outs.size() != 1)
      bench("get_outs failed for the real output");
    crypto::public_key key;
    rct::key mask;
    if (!epee::string_tools::hex_to_pod(ores.outs[0].key, key) || !epee::string_tools::hex_to_pod(ores.outs[0].mask, mask))
      bench("get_outs returned bad hex for the real output");
    if (key != real_key)
      bench("the daemon's key for that global index is not the wallet's output key");
    picked.push_back({real_gidx, rct::ctkey{rct::pk2rct(key), mask}});

    std::sort(picked.begin(), picked.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
    src.outputs = picked;
    for (size_t k = 0; k < picked.size(); ++k)
      if (picked[k].first == real_gidx)
        src.real_output = k;
  }

  uint64_t fee_per_byte(daemon_t &d, uint64_t &mask)
  {
    cryptonote::COMMAND_RPC_GET_BASE_FEE_ESTIMATE::request req{};
    cryptonote::COMMAND_RPC_GET_BASE_FEE_ESTIMATE::response res{};
    req.grace_blocks = 10;
    d.json_rpc("get_fee_estimate", req, res);
    mask = res.quantization_mask ? res.quantization_mask : 1;
    // The LOWEST priority level, which is what the pool requires. The tool used the highest
    // level until spec 2f, but that one (290000000/byte on regtest, against 5800 for the
    // lowest) times a 37 KB hybrid BQ input is ~12 HRG: more than the e2e outputs hold.
    uint64_t f = res.fee;
    if (!res.fees.empty())
      f = std::max(f, res.fees[0]);
    return f;
  }

  // Build with a fee, measure the weight, rebuild with twice the needed fee (overpaying is
  // harmless here and keeps the fee rule out of the picture).
  template<typename Build>
  cryptonote::transaction build_with_fee(daemon_t &d, uint64_t total, Build build)
  {
    uint64_t qmask = 1;
    const uint64_t per_byte = fee_per_byte(d, qmask);
    uint64_t fee = total / 100;
    cryptonote::transaction tx;
    for (int pass = 0; pass < 2; ++pass)
    {
      if (fee >= total)
        bench("the output is too small to pay the fee");
      if (!build(fee, tx))
        bench("construct_tx failed (see the log); nothing was submitted");
      const uint64_t weight = cryptonote::get_transaction_weight(tx);
      uint64_t needed = 2 * weight * per_byte;
      needed = (needed + qmask - 1) / qmask * qmask;
      if (pass == 0)
        fee = std::max(needed, (uint64_t)1);
    }
    return tx;
  }

  void submit_blob(daemon_t &d, const cryptonote::blobdata &blob, const crypto::hash &txid)
  {
    cryptonote::COMMAND_RPC_SEND_RAW_TX::request req{};
    cryptonote::COMMAND_RPC_SEND_RAW_TX::response res{};
    req.tx_as_hex = epee::string_tools::buff_to_hex_nodelimer(blob);
    req.do_not_relay = false;
    req.do_sanity_checks = false;   // the rings are picked at random, not by the wallet's gamma
    d.json("/send_raw_transaction", req, res);
    if (res.status == CORE_RPC_STATUS_OK && !res.not_relayed)
    {
      std::cout << "RESULT accepted txid=" << epee::string_tools::pod_to_hex(txid) << std::endl;
      return;
    }
    std::cout << "RESULT rejected status=" << res.status << " reason=\"" << res.reason << "\""
              << (res.double_spend ? " double_spend" : "") << (res.invalid_input ? " invalid_input" : "")
              << (res.low_mixin ? " low_mixin" : "") << (res.fee_too_low ? " fee_too_low" : "")
              << (res.too_few_outputs ? " too_few_outputs" : "") << (res.sanity_check_failed ? " sanity_check_failed" : "")
              << (res.not_relayed ? " not_relayed" : "") << std::endl;
  }

  void submit(daemon_t &d, const cryptonote::transaction &tx)
  {
    submit_blob(d, cryptonote::tx_to_blob(tx), cryptonote::get_transaction_hash(tx));
  }
}

int main(int argc, char **argv)
{
  if (argc < 2)
    bench("usage: info|ring|pq --wallet <file> [--gidx <n> --daemon <host:port> --dest <address>]");
  const std::string mode = argv[1];
  std::map<std::string, std::string> opt;
  for (int i = 2; i + 1 < argc; i += 2)
    opt[argv[i]] = argv[i + 1];
  if (!opt.count("--wallet"))
    bench("--wallet is required");
  mlog_configure("", true);
  mlog_set_log_level(0);

  tools::wallet2 w(cryptonote::MAINNET, 1, true);
  try { w.load(opt["--wallet"], ""); }
  catch (const std::exception &e) { bench(std::string("cannot open the wallet: ") + e.what()); }
  {
    const cryptonote::account_keys &k = w.get_account().get_keys();
    crypto::public_key b_pub;
    if (!crypto::secret_key_to_public_key(k.m_spend_secret_key, b_pub) || b_pub != k.m_account_address.m_spend_public_key)
      w.decrypt_keys("");
  }
  const cryptonote::account_keys &keys = w.get_account().get_keys();
  if (!keys.pq_keys)
    bench("not a BQ wallet");

  if (mode == "info")
  {
    const auto &tds = wallet_accessor_test::transfers(w);
    std::cout << "wallet outputs: " << tds.size() << std::endl;
    size_t n = 0;
    for (size_t i = 0; i < tds.size(); ++i)
    {
      crypto::pqc::kyber_shared_secret ss;
      if (!wallet_accessor_test::recover_ss(w, tds[i], ss))
      {
        std::cout << "classic gidx=" << tds[i].m_global_output_index << " amount=" << tds[i].amount()
                  << " subaddr=" << tds[i].m_subaddr_index.major << "," << tds[i].m_subaddr_index.minor << std::endl;
        continue;
      }
      memwipe(&ss, sizeof(ss));
      ++n;
      std::cout << "BQ gidx=" << tds[i].m_global_output_index << " amount=" << tds[i].amount()
                << " height=" << tds[i].m_block_height << " spent=" << (tds[i].m_spent ? 1 : 0)
                << " subaddr=" << tds[i].m_subaddr_index.major << "," << tds[i].m_subaddr_index.minor << std::endl;
    }
    std::cout << "BQ outputs: " << n << std::endl;
    return 0;
  }

  if (mode != "ring" && mode != "pq")
    bench("unknown mode " + mode);
  if (!opt.count("--gidx") || !opt.count("--daemon") || !opt.count("--dest"))
    bench("--gidx, --daemon and --dest are required");
  const uint64_t gidx = std::stoull(opt["--gidx"]);
  cryptonote::address_parse_info dest;
  if (!cryptonote::get_account_address_from_str(dest, cryptonote::MAINNET, opt["--dest"]))
    bench("bad --dest address");

  bq_output bq;
  if (!find_bq(w, gidx, bq))
    bench("global index " + opt["--gidx"] + " is not a BQ output of this wallet");
  const tools::wallet2::transfer_details &td = wallet_accessor_test::transfers(w)[bq.td_index];
  const uint64_t amount = td.amount();
  daemon_t d(opt["--daemon"]);

  cryptonote::tx_source_entry src{};
  src.real_out_tx_key = cryptonote::get_tx_pub_key_from_extra(td.m_tx, td.m_pk_index);
  src.real_out_additional_tx_keys = cryptonote::get_additional_tx_pub_keys_from_extra(td.m_tx);
  src.real_output_in_tx_index = td.m_internal_output_index;
  src.amount = amount;
  src.rct = true;
  src.mask = td.m_mask;

  cryptonote::transaction tx;
  if (mode == "ring")
  {
    // A sender identity whose ordinary derivation lands on P': spend key b + t. For the output
    // at subaddress (0,0), P' = Hs(D||i)*G + B + t*G, so with B' = (b+t)*G the stock
    // generate_key_image_helper finds the output and returns x' = Hs(D||i) + b + t — exactly the
    // secret the CLSAG needs. No consensus rule is bypassed: this is what any holder of x' does.
    if (td.m_subaddr_index.major != 0 || td.m_subaddr_index.minor != 0)
      bench("ring mode needs a BQ output received on the primary address (0,0)");
    crypto::secret_key t;
    if (!cryptonote::derive_bq_output_tweak(bq.ss, td.m_internal_output_index, t))
      bench("degenerate BQ tweak");
    cryptonote::account_keys twin = keys;
    twin.pq_keys = boost::none;
    twin.pq_dilithium = boost::none;
    twin.pq_root = boost::none;
    sc_add(reinterpret_cast<unsigned char*>(&twin.m_spend_secret_key),
           reinterpret_cast<const unsigned char*>(&keys.m_spend_secret_key),
           reinterpret_cast<const unsigned char*>(&t));
    memwipe(&t, sizeof(t));
    cryptonote::account_public_address twin_addr{};
    crypto::secret_key_to_public_key(twin.m_spend_secret_key, twin_addr.m_spend_public_key);
    twin_addr.m_view_public_key = keys.m_account_address.m_view_public_key;
    twin.m_account_address = twin_addr;
    std::unordered_map<crypto::public_key, cryptonote::subaddress_index> twin_subs{{twin_addr.m_spend_public_key, {0, 0}}};

    pick_ring(d, gidx, td.get_public_key(), src);
    std::cout << "ring of " << src.outputs.size() << " built around BQ output " << gidx << std::endl;
    tx = build_with_fee(d, amount, [&](uint64_t fee, cryptonote::transaction &out_tx) {
      std::vector<cryptonote::tx_source_entry> sources{src};
      const uint64_t half = (amount - fee) / 2;
      std::vector<cryptonote::tx_destination_entry> dsts{
        cryptonote::tx_destination_entry(half, dest.address, false),
        cryptonote::tx_destination_entry(amount - fee - half, twin_addr, false)};
      crypto::secret_key tx_key;
      std::vector<crypto::secret_key> additional;
      const rct::RCTConfig cfg{rct::RangeProofPaddedBulletproof, 4};
      const bool ok = cryptonote::construct_tx_and_get_tx_key(twin, twin_subs, sources, dsts, boost::none,
          std::vector<uint8_t>(), out_tx, tx_key, additional, true, cfg, true, HF_VERSION_PQ);
      memwipe(&tx_key, sizeof(tx_key));
      return ok;
    });
    memwipe(&twin.m_spend_secret_key, sizeof(twin.m_spend_secret_key));
  }
  else
  {
    src.outputs.push_back({gidx, rct::ctkey{rct::pk2rct(td.get_public_key()), rct::commit(amount, td.m_mask)}});
    src.real_output = 0;
    src.is_pq = true;
    src.pq_ss = bq.ss;
    src.pq_subaddr = td.m_subaddr_index;
    tx = build_with_fee(d, amount, [&](uint64_t fee, cryptonote::transaction &out_tx) {
      std::vector<cryptonote::tx_source_entry> sources{src};
      const uint64_t half = (amount - fee) / 2;
      std::vector<cryptonote::tx_destination_entry> dsts{
        cryptonote::tx_destination_entry(half, dest.address, false),
        cryptonote::tx_destination_entry(amount - fee - half, dest.address, false)};
      crypto::secret_key tx_key;
      std::vector<crypto::secret_key> additional;
      const rct::RCTConfig cfg{rct::RangeProofPaddedBulletproof, 4};
      const bool ok = cryptonote::construct_tx_and_get_tx_key(keys, wallet_accessor_test::subaddresses(w), sources, dsts,
          boost::none, std::vector<uint8_t>(), out_tx, tx_key, additional, true, cfg, true, HF_VERSION_PQ);
      memwipe(&tx_key, sizeof(tx_key));
      return ok;
    });
    std::cout << "post-quantum spend built for BQ output " << gidx << " (output height " << td.m_block_height << ")" << std::endl;
  }
  memwipe(&bq.ss, sizeof(bq.ss));
  if (src.pq_ss)
    memwipe(&*src.pq_ss, sizeof(*src.pq_ss));

  const std::string tamper = opt.count("--tamper") ? opt["--tamper"] : std::string();
  if (!tamper.empty())
  {
    if (mode != "pq" || tx.vin.size() != 1 || tx.vin[0].type() != typeid(cryptonote::txin_to_key_pq))
      bench("--tamper needs a pq spend with one post-quantum input");
    cryptonote::txin_to_key_pq &in = boost::get<cryptonote::txin_to_key_pq>(tx.vin[0]);
    if (tamper == "mldsa")
      in.auth->mldsa_sig[17] ^= 0x01;
    else if (tamper == "slh")
      in.auth->slh_sig[SLH_DSA_256S_SIG_TAMPER_AT] ^= 0x01;
    else if (tamper == "slh-key")
    {
      // A valid SLH-DSA key of this very wallet, but of another subaddress: (c) must reject.
      const cryptonote::subaddress_index other{td.m_subaddr_index.major, td.m_subaddr_index.minor + 1};
      crypto::pqc::pq_slh_keys k{};
      if (!cryptonote::generate_pq_slh_keys(keys, other, k))
        bench("cannot derive the SLH-DSA key of another subaddress");
      memcpy(in.auth->slh_pk, k.slh_pk, sizeof(in.auth->slh_pk));
      memwipe(&k, sizeof(k));
    }
    else if (tamper == "type02")
    {
      // The serialiser refuses to write a retired type, so patch the byte in the blob, as a
      // hostile peer would send it. It sits right before auth_blind and the ML-DSA key.
      cryptonote::blobdata blob = cryptonote::tx_to_blob(tx);
      std::string marker(1, (char)crypto::pqc::PQ_AUTH_TYPE_MLDSA87_SLHDSA256S);
      marker.append(reinterpret_cast<const char*>(&in.auth_blind), sizeof(in.auth_blind));
      marker.append(reinterpret_cast<const char*>(in.auth->mldsa_pk), 16);
      const size_t at = blob.find(marker);
      if (at == std::string::npos || blob.find(marker, at + 1) != std::string::npos)
        bench("cannot locate the auth_type byte in the blob");
      blob[at] = 0x02;
      std::cout << "tamper type02: auth_type byte patched to 0x02" << std::endl;
      submit_blob(d, blob, cryptonote::get_transaction_hash(tx));
      return 0;
    }
    else
      bench("unknown --tamper " + tamper);
    std::cout << "tamper " << tamper << " applied" << std::endl;
  }
  submit(d, tx);
  return 0;
}
