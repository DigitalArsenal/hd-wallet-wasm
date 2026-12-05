// Native FIPS 203 / 204 / 205 known-answer and round-trip tests for pqc.cpp,
// plus `--emit`, which prints the deterministic outputs that
// wasm/test/pqc.e2e.mjs compares across native C++, browser WASM and WASI.
//
// usage: test_pqc <test/fixtures/pqc-fips-kat-v1.txt> [--emit]

#include "hd_wallet/pqc.h"

#include <openssl/evp.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using namespace hd_wallet::pqc;
namespace sdnpq = hd_wallet::sdn::pq;

int g_failures = 0;
int g_checks = 0;

void check(bool ok, const std::string& name) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::fprintf(stderr, "FAIL: %s\n", name.c_str());
    }
}

Bytes from_hex(const std::string& hex) {
    Bytes out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}

std::string to_hex(const uint8_t* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 15]);
    }
    return out;
}
std::string to_hex(const Bytes& data) { return to_hex(data.data(), data.size()); }

std::string sha256_hex(const uint8_t* data, size_t size) {
    uint8_t digest[32];
    unsigned int len = 0;
    EVP_Digest(data, size, digest, &len, EVP_sha256(), nullptr);
    return to_hex(digest, 32);
}
std::string sha256_hex(const Bytes& data) { return sha256_hex(data.data(), data.size()); }

using Record = std::map<std::string, std::string>;

std::vector<std::pair<std::string, Record>> read_fixture(const char* path) {
    std::ifstream in(path);
    std::vector<std::pair<std::string, Record>> records;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        if (line[0] == '[') {
            records.emplace_back(line.substr(1, line.size() - 2), Record{});
            continue;
        }
        const size_t eq = line.find(" = ");
        if (eq == std::string::npos || records.empty()) continue;
        records.back().second[line.substr(0, eq)] = line.substr(eq + 3);
    }
    return records;
}

// ---- Frozen deterministic E2E inputs (also in wasm/test/pqc.e2e.mjs) ----
// BIP-39 seed of "abandon abandon ... about" with passphrase "TREZOR".
const char* kMasterSeedHex =
    "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1"
    "e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";
const char* kMessage = "sdn-pq-hd-purpose-v2 e2e vector";

Bytes eseed_fixture() {
    Bytes e(kHybridEncapsRandomSize);
    for (size_t i = 0; i < e.size(); ++i) e[i] = static_cast<uint8_t>(i);
    return e;
}

void run_kats(const char* path) {
    const auto records = read_fixture(path);
    check(records.size() == 9, "fixture holds 9 records");
    std::map<std::string, Record> first_keygen;
    for (const auto& [name, r] : records) {
        if (name == "ml-kem-768-keygen" || name == "ml-kem-1024-keygen") {
            const MlKemLevel level = name == "ml-kem-768-keygen" ? MlKemLevel::MlKem768
                                                                 : MlKemLevel::MlKem1024;
            const Bytes seed = from_hex(r.at("seed"));
            Bytes pk(2048);
            const int32_t n = mlkem_keygen(level, seed.data(), pk.data(), pk.size());
            pk.resize(n > 0 ? n : 0);
            check(to_hex(pk) == r.at("pub"), "FIPS 203 keygen " + name + " " + r.at("source"));
            if (!first_keygen.count(name)) first_keygen[name] = r;
        } else if (name == "ml-kem-768-encap" || name == "ml-kem-1024-encap") {
            const bool k768 = name == "ml-kem-768-encap";
            const MlKemLevel level = k768 ? MlKemLevel::MlKem768 : MlKemLevel::MlKem1024;
            const Bytes pk = from_hex(r.at("pub"));
            const Bytes m = from_hex(r.at("m"));
            Bytes ct(2048);
            uint8_t ss[32];
            const int32_t n = mlkem_encaps(level, pk.data(), pk.size(), m.data(), ct.data(),
                                           ct.size(), ss);
            ct.resize(n > 0 ? n : 0);
            check(to_hex(ct) == r.at("ct"), "FIPS 203 encaps ciphertext " + name);
            check(to_hex(ss, 32) == r.at("ss"), "FIPS 203 encaps shared secret " + name);
            const Record& kg = first_keygen[k768 ? "ml-kem-768-keygen" : "ml-kem-1024-keygen"];
            const Bytes seed = from_hex(kg.at("seed"));
            uint8_t ss2[32];
            check(mlkem_decaps(level, seed.data(), ct.data(), ct.size(), ss2) == 32
                      && to_hex(ss2, 32) == r.at("ss"),
                  "FIPS 203 decaps " + name);
        } else if (name == "ml-dsa-65-keygen" || name == "ml-dsa-87-keygen") {
            const MlDsaLevel level = name == "ml-dsa-65-keygen" ? MlDsaLevel::MlDsa65
                                                                : MlDsaLevel::MlDsa87;
            const Bytes seed = from_hex(r.at("seed"));
            Bytes pk(4096);
            const int32_t n = mldsa_keygen(level, seed.data(), pk.data(), pk.size());
            pk.resize(n > 0 ? n : 0);
            check(to_hex(pk) == r.at("pub"), "FIPS 204 keygen " + name + " " + r.at("source"));
        } else if (name == "slh-dsa-sha2-256s-keygen") {
            const Bytes seed = from_hex(r.at("seed"));
            Bytes pk(64);
            const int32_t n = slhdsa_keygen(seed.data(), pk.data(), pk.size());
            pk.resize(n > 0 ? n : 0);
            check(to_hex(pk) == r.at("pub"), "FIPS 205 keygen " + name + " " + r.at("source"));
        } else {
            check(false, "unknown fixture record " + name);
        }
    }
}

void run_round_trips() {
    const Bytes master = from_hex(kMasterSeedHex);
    const auto* msg = reinterpret_cast<const uint8_t*>(kMessage);
    const size_t msg_len = std::strlen(kMessage);

    // ML-KEM fresh randomness
    for (MlKemLevel level : {MlKemLevel::MlKem768, MlKemLevel::MlKem1024}) {
        Bytes seed(64, 0x42), pk(2048), ct(2048);
        const int32_t pk_len = mlkem_keygen(level, seed.data(), pk.data(), pk.size());
        uint8_t ss[32], ss2[32];
        const int32_t ct_len = mlkem_encaps(level, pk.data(), pk_len, nullptr, ct.data(),
                                            ct.size(), ss);
        check(ct_len > 0 && mlkem_decaps(level, seed.data(), ct.data(), ct_len, ss2) == 32
                  && std::memcmp(ss, ss2, 32) == 0,
              "ML-KEM random round trip");
        ct[5] ^= 1;
        check(mlkem_decaps(level, seed.data(), ct.data(), ct_len, ss2) == 32
                  && std::memcmp(ss, ss2, 32) != 0,
              "ML-KEM implicit rejection of a tampered ciphertext");
        check(mlkem_encaps(level, pk.data(), pk_len - 1, nullptr, ct.data(), ct.size(), ss) < 0,
              "ML-KEM rejects a short public key");
    }

    // sdn-pq-hd-purpose-v2 + hybrid + ECIES-PQ + ML-DSA-65
    Bytes enc_seed(96), auth_seed(32);
    check(sdnpq::derive_seed(master.data(), 0, sdnpq::Purpose::Encryption, enc_seed.data(),
                             enc_seed.size()) == 96,
          "derive encryption seed");
    check(sdnpq::derive_seed(master.data(), 0, sdnpq::Purpose::Authentication, auth_seed.data(),
                             auth_seed.size()) == 32,
          "derive authentication seed");
    check(sdnpq::derive_seed(master.data(), 0x80000000u, sdnpq::Purpose::Encryption,
                             enc_seed.data(), enc_seed.size()) < 0,
          "hardened-range account index is rejected");
    sdnpq::derive_seed(master.data(), 0, sdnpq::Purpose::Encryption, enc_seed.data(),
                       enc_seed.size());
    Bytes auth_pk(1952), enc_pk(1216), pub_pk(1952);
    check(sdnpq::derive_public_identity(master.data(), 0, auth_pk.data(), enc_pk.data(),
                                        pub_pk.data()) == 0,
          "derive public identity");
    check(auth_pk != pub_pk, "authentication and publication keys differ");

    uint8_t ss[32], ss2[32];
    Bytes ct(kHybridCiphertextSize);
    check(hybrid_encaps(enc_pk.data(), enc_pk.size(), nullptr, ct.data(), ct.size(), ss) == 1120
              && hybrid_decaps(enc_seed.data(), ct.data(), ct.size(), ss2) == 32
              && std::memcmp(ss, ss2, 32) == 0,
          "hybrid round trip");
    ct[0] ^= 1;  // X25519 ephemeral key
    check(hybrid_decaps(enc_seed.data(), ct.data(), ct.size(), ss2) < 0
              || std::memcmp(ss, ss2, 32) != 0,
          "hybrid rejects a tampered X25519 ciphertext");

    const char* plaintext = "post-quantum field key";
    const char* aad = "sdn-field:v2";
    for (EciesPqKdf kdf : {EciesPqKdf::HkdfSha256, EciesPqKdf::HkdfSha384}) {
        const size_t pt_len = std::strlen(plaintext);
        Bytes env(pt_len + kEciesPqOverhead);
        const int32_t env_len = ecies_pq_encrypt(
            enc_pk.data(), enc_pk.size(), kdf, reinterpret_cast<const uint8_t*>(aad),
            std::strlen(aad), reinterpret_cast<const uint8_t*>(plaintext), pt_len, env.data(),
            env.size());
        check(env_len == static_cast<int32_t>(env.size()), "ECIES-PQ encrypt");
        Bytes out(pt_len);
        check(ecies_pq_decrypt(enc_seed.data(), kdf, reinterpret_cast<const uint8_t*>(aad),
                               std::strlen(aad), env.data(), env.size(), out.data(),
                               out.size()) == static_cast<int32_t>(pt_len)
                  && std::memcmp(out.data(), plaintext, pt_len) == 0,
              "ECIES-PQ decrypt");
        for (size_t pos : {size_t{3}, size_t{600}, size_t{1121}, env.size() - 20, env.size() - 1}) {
            Bytes bad = env;
            bad[pos] ^= 0x80;
            check(ecies_pq_decrypt(enc_seed.data(), kdf, reinterpret_cast<const uint8_t*>(aad),
                                   std::strlen(aad), bad.data(), bad.size(), out.data(),
                                   out.size()) < 0,
                  "ECIES-PQ rejects tampering at byte " + std::to_string(pos));
        }
        check(ecies_pq_decrypt(enc_seed.data(), kdf, reinterpret_cast<const uint8_t*>("x"), 1,
                               env.data(), env.size(), out.data(), out.size()) < 0,
              "ECIES-PQ rejects a different AAD");
    }

    for (MlDsaLevel level : {MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87}) {
        Bytes pk(4096), sig(8192);
        const int32_t pk_len = mldsa_keygen(level, auth_seed.data(), pk.data(), pk.size());
        for (bool deterministic : {false, true}) {
            const int32_t sig_len = mldsa_sign(level, auth_seed.data(), msg, msg_len,
                                               deterministic, sig.data(), sig.size());
            check(sig_len > 0, "ML-DSA sign");
            check(mldsa_verify(level, pk.data(), pk_len, msg, msg_len, sig.data(), sig_len) == 1,
                  "ML-DSA verify");
            sig[10] ^= 1;
            check(mldsa_verify(level, pk.data(), pk_len, msg, msg_len, sig.data(), sig_len) == 0,
                  "ML-DSA rejects a tampered signature");
            sig[10] ^= 1;
            check(mldsa_verify(level, pk.data(), pk_len, msg, msg_len - 1, sig.data(), sig_len)
                      == 0,
                  "ML-DSA rejects a different message");
        }
    }

    Bytes slh_seed(96, 7), slh_pk(64), slh_sig(kSlhDsaSignatureSize);
    slhdsa_keygen(slh_seed.data(), slh_pk.data(), slh_pk.size());
    check(slhdsa_sign(slh_seed.data(), msg, msg_len, false, slh_sig.data(), slh_sig.size())
              == static_cast<int32_t>(kSlhDsaSignatureSize),
          "SLH-DSA sign");
    check(slhdsa_verify(slh_pk.data(), 64, msg, msg_len, slh_sig.data(), slh_sig.size()) == 1,
          "SLH-DSA verify");
    slh_sig[100] ^= 1;
    check(slhdsa_verify(slh_pk.data(), 64, msg, msg_len, slh_sig.data(), slh_sig.size()) == 0,
          "SLH-DSA rejects a tampered signature");
}

// Deterministic outputs, one JSON object, compared byte-for-byte by the E2E.
void emit() {
    const Bytes master = from_hex(kMasterSeedHex);
    const auto* msg = reinterpret_cast<const uint8_t*>(kMessage);
    const size_t msg_len = std::strlen(kMessage);
    std::printf("{\"accounts\":[");
    for (uint32_t account = 0; account < 2; ++account) {
        Bytes auth(32), enc(96), pub(32);
        sdnpq::derive_seed(master.data(), account, sdnpq::Purpose::Authentication, auth.data(), 32);
        sdnpq::derive_seed(master.data(), account, sdnpq::Purpose::Encryption, enc.data(), 96);
        sdnpq::derive_seed(master.data(), account, sdnpq::Purpose::Publication, pub.data(), 32);
        Bytes auth_pk(1952), enc_pk(1216), pub_pk(1952);
        sdnpq::derive_public_identity(master.data(), account, auth_pk.data(), enc_pk.data(),
                                      pub_pk.data());
        const Bytes eseed = eseed_fixture();
        Bytes ct(1120);
        uint8_t ss[32];
        hybrid_encaps(enc_pk.data(), enc_pk.size(), eseed.data(), ct.data(), ct.size(), ss);
        Bytes sig65(kMlDsa65SignatureSize);
        mldsa_sign(MlDsaLevel::MlDsa65, auth.data(), msg, msg_len, true, sig65.data(),
                   sig65.size());
        Bytes pub_sig(kMlDsa65SignatureSize);
        mldsa_sign(MlDsaLevel::MlDsa65, pub.data(), msg, msg_len, true, pub_sig.data(),
                   pub_sig.size());
        std::printf(
            "%s{\"account\":%u,\"authSeed\":\"%s\",\"encryptionSeed\":\"%s\","
            "\"publicationSeed\":\"%s\",\"authPublicKeySha256\":\"%s\","
            "\"encryptionPublicKey\":\"%s\",\"publicationPublicKeySha256\":\"%s\","
            "\"hybridCiphertextSha256\":\"%s\",\"hybridSharedSecret\":\"%s\","
            "\"authSignatureSha256\":\"%s\",\"publicationSignatureSha256\":\"%s\"}",
            account == 0 ? "" : ",", account, to_hex(auth).c_str(), to_hex(enc).c_str(),
            to_hex(pub).c_str(), sha256_hex(auth_pk).c_str(), to_hex(enc_pk).c_str(),
            sha256_hex(pub_pk).c_str(), sha256_hex(ct).c_str(), to_hex(ss, 32).c_str(),
            sha256_hex(sig65).c_str(), sha256_hex(pub_sig).c_str());
    }
    Bytes auth(32);
    sdnpq::derive_seed(master.data(), 0, sdnpq::Purpose::Authentication, auth.data(), 32);
    Bytes sig87(kMlDsa87SignatureSize), pk87(kMlDsa87PublicKeySize);
    mldsa_keygen(MlDsaLevel::MlDsa87, auth.data(), pk87.data(), pk87.size());
    mldsa_sign(MlDsaLevel::MlDsa87, auth.data(), msg, msg_len, true, sig87.data(), sig87.size());
    Bytes slh_seed(96);
    for (size_t i = 0; i < 96; ++i) slh_seed[i] = static_cast<uint8_t>(0xa0 ^ i);
    Bytes slh_pk(64), slh_sig(kSlhDsaSignatureSize);
    slhdsa_keygen(slh_seed.data(), slh_pk.data(), slh_pk.size());
    slhdsa_sign(slh_seed.data(), msg, msg_len, true, slh_sig.data(), slh_sig.size());
    std::printf(
        "],\"mlDsa87PublicKeySha256\":\"%s\",\"mlDsa87SignatureSha256\":\"%s\","
        "\"slhDsaPublicKey\":\"%s\",\"slhDsaSignatureSha256\":\"%s\"}\n",
        sha256_hex(pk87).c_str(), sha256_hex(sig87).c_str(), to_hex(slh_pk).c_str(),
        sha256_hex(slh_sig).c_str());
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <pqc-fips-kat-v1.txt> [--emit]\n", argv[0]);
        return 2;
    }
    run_kats(argv[1]);
    if (argc > 2 && std::strcmp(argv[2], "--emit") == 0) {
        if (g_failures != 0) return 1;
        emit();
        return 0;
    }
    run_round_trips();
    std::printf("test_pqc: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
