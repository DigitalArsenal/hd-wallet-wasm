// Cross-check: a module-delivery key proof signed by hd-wallet-wasm, verified by
// the key server's own verifier (space-data-network-modules
// common/epm/epm_key_proof.cpp), compiled from that repository's source.
//
// Built and run by scripts/cross-verify-epm-key-proof.mjs. Input file: one
// field per line, in this order:
//   accountXpub, keyPath, publicKeyHex, signedPayloadHex, signatureHex,
//   sessionPublicKeyHex (3904 hex), expiresAt (unix seconds), domain
// Prints one line per check; exits 1 when any check is not as expected.
#include "epm_key_proof.h"

#include <cryptopp/asn.h>
#include <cryptopp/dsa.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/ecp.h>
#include <cryptopp/oids.h>
#include <cryptopp/sha.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

using namespace sdn::epm;

namespace {

int g_fail = 0;

void Expect(const std::string& got, const std::string& want, const char* name) {
  const bool ok = got == want;
  std::printf("  %s  %s: \"%s\"\n", ok ? "ok  " : "FAIL", name, got.c_str());
  if (!ok) {
    std::printf("        expected \"%s\"\n", want.c_str());
    ++g_fail;
  }
}

std::vector<uint8_t> Unhex(const std::string& s) {
  std::vector<uint8_t> out;
  for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
  }
  return out;
}

// The same secp256k1 verifier the modules repository's tests use.
Secp256k1Verify MakeSecpVerify() {
  return [](const uint8_t* m, std::size_t ml, const uint8_t* s, std::size_t sl,
            const uint8_t* p, std::size_t pl) -> bool {
    using namespace CryptoPP;
    static const DL_GroupParameters_EC<ECP> params(ASN1::secp256k1());
    ECP::Point point;
    if (!params.GetCurve().DecodePoint(point, p, pl)) return false;
    ECDSA<ECP, SHA256>::PublicKey publicKey;
    publicKey.Initialize(ASN1::secp256k1(), point);
    ECDSA<ECP, SHA256>::Verifier verifier(publicKey);
    std::vector<uint8_t> p1363(verifier.SignatureLength(), 0);
    if (DSAConvertSignatureFormat(p1363.data(), p1363.size(), DSA_P1363, s, sl, DSA_DER) == 0) {
      return false;
    }
    return verifier.VerifyMessage(m, ml, p1363.data(), p1363.size());
  };
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <proof-lines-file>\n", argv[0]);
    return 2;
  }
  std::ifstream in(argv[1]);
  std::vector<std::string> f;
  for (std::string line; std::getline(in, line);) f.push_back(line);
  if (f.size() != 8) {
    std::fprintf(stderr, "expected 8 lines, got %zu\n", f.size());
    return 2;
  }
  const std::string& xpub = f[0];
  const std::string& path = f[1];
  const std::vector<uint8_t> session = Unhex(f[5]);
  if (session.size() != kMlDsa65PublicKeyBytes) {
    std::fprintf(stderr, "session key is %zu bytes, not %zu\n", session.size(),
                 kMlDsa65PublicKeyBytes);
    return 2;
  }
  const int64_t expires = std::stoll(f[6]);
  const std::string& domain = f[7];

  ChainProof proof;
  proof.public_key = f[2];
  proof.key_path = path;
  proof.signed_payload = f[3];
  proof.signature = f[4];
  proof.algorithm = "secp256k1";
  proof.encoding = "der";
  EpmFields epm;
  epm.chain_proofs.push_back(proof);

  const Secp256k1Verify verify = MakeSecpVerify();
  const int64_t now = expires - 3600;

  std::printf("epm_key_proof.cpp VerifySessionKeyProof on the hd-wallet-wasm proof:\n");
  Expect(VerifySessionKeyProof(epm, xpub, path, session.data(), now, verify, domain), "",
         "valid v2 proof accepted");
  Expect(VerifySessionKeyProof(epm, xpub, path, session.data(), now, verify, ""), "",
         "valid v2 proof accepted (no requested domain)");

  std::vector<uint8_t> other = session;
  other[100] ^= 1;
  Expect(VerifySessionKeyProof(epm, xpub, path, other.data(), now, verify, domain),
         "account key proof names another session key", "other session key refused");
  Expect(VerifySessionKeyProof(epm, xpub, path, session.data(), now, verify, "evil.example"),
         "account key proof is for another origin", "other origin refused");
  Expect(VerifySessionKeyProof(epm, xpub, path, session.data(), expires, verify, domain),
         "account key proof expired", "expired refused");
  Expect(VerifySessionKeyProof(epm, xpub, path, session.data(),
                               expires - (24LL * 3600 + 6 * 60), verify, domain),
         "account key proof valid for too long", "over 24 h + 5 min refused");

  EpmFields bad_sig = epm;
  std::string& sig = bad_sig.chain_proofs[0].signature;
  sig[sig.size() - 1] = sig[sig.size() - 1] == '0' ? '1' : '0';
  Expect(VerifySessionKeyProof(bad_sig, xpub, path, session.data(), now, verify, domain),
         "account key proof signature invalid", "tampered signature refused");

  // A version 1 header over the same body: the server refuses it as malformed.
  EpmFields v1 = epm;
  std::vector<uint8_t> payload = Unhex(f[3]);
  std::string text(payload.begin(), payload.end());
  text.replace(0, std::string("sdn-module-delivery-key/2").size(), "sdn-module-delivery-key/1");
  static const char* kDigits = "0123456789abcdef";
  std::string hex;
  for (unsigned char c : text) { hex += kDigits[c >> 4]; hex += kDigits[c & 15]; }
  v1.chain_proofs[0].signed_payload = hex;
  Expect(VerifySessionKeyProof(v1, xpub, path, session.data(), now, verify, domain),
         "malformed account key proof statement", "version 1 header refused");

  std::printf(g_fail == 0 ? "ALL PASS\n" : "%d FAILED\n", g_fail);
  return g_fail == 0 ? 0 : 1;
}
