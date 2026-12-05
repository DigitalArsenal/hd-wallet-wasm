/**
 * @file pqc.h
 * @brief Post-quantum primitives on OpenSSL 3.5 (FIPS 203 / 204 / 205) and
 *        the deterministic SDN identity scheme sdn-pq-hd-purpose-v2.
 *
 * Every function returns a negative hd_wallet::Error code on failure and
 * zeroes its outputs. Functions that write bytes return the number written;
 * verify functions return 1 (valid) or 0 (invalid).
 *
 * Wire formats (SDS v1.318.0):
 *   Hybrid X25519+ML-KEM-768 public key  = X25519 pk (32) || ML-KEM-768 ek (1184)   = 1216 B
 *   Hybrid seed (private key)             = X25519 sk (32) || ML-KEM-768 d || z (64) =   96 B
 *   Hybrid ciphertext                     = X25519 eph pk (32) || ML-KEM-768 ct (1088) = 1120 B
 *   Hybrid shared secret (X-Wing, the combiner of Go 1.26 crypto/hpke.MLKEM768X25519()):
 *     SHA3-256(ss_MLKEM || ss_X25519 || ct_X25519 || pk_X25519 || "\\.//^\\")
 * Go orders the hybrid public key and ciphertext ML-KEM first; the shared
 * secret is byte-identical, only the concatenation order differs.
 */

#ifndef HD_WALLET_PQC_H
#define HD_WALLET_PQC_H

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace hd_wallet::pqc {

// FIPS 203 ML-KEM
inline constexpr size_t kMlKemSeedSize = 64;  // d || z
inline constexpr size_t kMlKemSharedSecretSize = 32;
inline constexpr size_t kMlKemEncapsRandomSize = 32;  // m
inline constexpr size_t kMlKem768PublicKeySize = 1184;
inline constexpr size_t kMlKem768CiphertextSize = 1088;
inline constexpr size_t kMlKem1024PublicKeySize = 1568;
inline constexpr size_t kMlKem1024CiphertextSize = 1568;

// Hybrid X25519 + ML-KEM-768 (X-Wing combiner)
inline constexpr size_t kHybridSeedSize = 96;
inline constexpr size_t kHybridPublicKeySize = 1216;
inline constexpr size_t kHybridCiphertextSize = 1120;
inline constexpr size_t kHybridSharedSecretSize = 32;
inline constexpr size_t kHybridEncapsRandomSize = 64;  // ML-KEM m (32) || X25519 eph sk (32)
inline constexpr uint8_t kXWingLabel[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// ECIES-PQ: hybrid ciphertext || nonce (12) || AES-256-GCM ciphertext || tag (16)
inline constexpr size_t kEciesPqNonceSize = 12;
inline constexpr size_t kEciesPqTagSize = 16;
inline constexpr size_t kEciesPqOverhead =
    kHybridCiphertextSize + kEciesPqNonceSize + kEciesPqTagSize;

// FIPS 204 ML-DSA (pure, empty context string)
inline constexpr size_t kMlDsaSeedSize = 32;  // xi
inline constexpr size_t kMlDsa65PublicKeySize = 1952;
inline constexpr size_t kMlDsa65SignatureSize = 3309;
inline constexpr size_t kMlDsa87PublicKeySize = 2592;
inline constexpr size_t kMlDsa87SignatureSize = 4627;

// FIPS 205 SLH-DSA-SHA2-256s
inline constexpr size_t kSlhDsaSeedSize = 96;  // SK.seed || SK.prf || PK.seed
inline constexpr size_t kSlhDsaPublicKeySize = 64;
inline constexpr size_t kSlhDsaSignatureSize = 29792;

enum class MlKemLevel : int32_t { MlKem768 = 768, MlKem1024 = 1024 };
enum class MlDsaLevel : int32_t { MlDsa65 = 65, MlDsa87 = 87 };
enum class EciesPqKdf : int32_t { HkdfSha256 = 256, HkdfSha384 = 384 };

// ---- ML-KEM ----
int32_t mlkem_keygen(MlKemLevel level, const uint8_t* seed64,
                     uint8_t* public_key_out, size_t public_key_cap) noexcept;
/// m32 may be null (fresh randomness); a non-null m makes encapsulation
/// deterministic (FIPS 203 ML-KEM.Encaps_internal, for KATs).
int32_t mlkem_encaps(MlKemLevel level, const uint8_t* public_key, size_t public_key_len,
                     const uint8_t* m32, uint8_t* ciphertext_out, size_t ciphertext_cap,
                     uint8_t* shared_secret_out32) noexcept;
int32_t mlkem_decaps(MlKemLevel level, const uint8_t* seed64,
                     const uint8_t* ciphertext, size_t ciphertext_len,
                     uint8_t* shared_secret_out32) noexcept;

// ---- Hybrid X25519 + ML-KEM-768 ----
int32_t hybrid_keygen(const uint8_t* seed96, uint8_t* public_key_out,
                      size_t public_key_cap) noexcept;
/// eseed64 may be null; when given it is ML-KEM m (32) || X25519 eph sk (32).
int32_t hybrid_encaps(const uint8_t* public_key, size_t public_key_len,
                      const uint8_t* eseed64, uint8_t* ciphertext_out,
                      size_t ciphertext_cap, uint8_t* shared_secret_out32) noexcept;
int32_t hybrid_decaps(const uint8_t* seed96, const uint8_t* ciphertext,
                      size_t ciphertext_len, uint8_t* shared_secret_out32) noexcept;

// ---- ECIES-PQ (hybrid KEM + HKDF + AES-256-GCM) ----
int32_t ecies_pq_encrypt(const uint8_t* public_key, size_t public_key_len, EciesPqKdf kdf,
                         const uint8_t* aad, size_t aad_len,
                         const uint8_t* plaintext, size_t plaintext_len,
                         uint8_t* out, size_t out_cap) noexcept;
int32_t ecies_pq_decrypt(const uint8_t* seed96, EciesPqKdf kdf,
                         const uint8_t* aad, size_t aad_len,
                         const uint8_t* envelope, size_t envelope_len,
                         uint8_t* plaintext_out, size_t plaintext_cap) noexcept;

// ---- ML-DSA ----
int32_t mldsa_keygen(MlDsaLevel level, const uint8_t* seed32,
                     uint8_t* public_key_out, size_t public_key_cap) noexcept;
/// Pure ML-DSA with the empty context string. deterministic=false is the
/// FIPS 204 hedged variant (fresh rnd); true uses rnd = 0^32.
int32_t mldsa_sign(MlDsaLevel level, const uint8_t* seed32,
                   const uint8_t* message, size_t message_len, bool deterministic,
                   uint8_t* signature_out, size_t signature_cap) noexcept;
int32_t mldsa_verify(MlDsaLevel level, const uint8_t* public_key, size_t public_key_len,
                     const uint8_t* message, size_t message_len,
                     const uint8_t* signature, size_t signature_len) noexcept;

// ---- SLH-DSA-SHA2-256s ----
int32_t slhdsa_keygen(const uint8_t* seed96, uint8_t* public_key_out,
                      size_t public_key_cap) noexcept;
int32_t slhdsa_sign(const uint8_t* seed96, const uint8_t* message, size_t message_len,
                    bool deterministic, uint8_t* signature_out,
                    size_t signature_cap) noexcept;
int32_t slhdsa_verify(const uint8_t* public_key, size_t public_key_len,
                      const uint8_t* message, size_t message_len,
                      const uint8_t* signature, size_t signature_len) noexcept;

}  // namespace hd_wallet::pqc

namespace hd_wallet::sdn::pq {

/// SDN identity scheme name for the post-quantum identity.
inline constexpr std::string_view kIdentityScheme = "sdn-pq-hd-purpose-v2";
inline constexpr std::string_view kHkdfSalt = "sdn-pq-hd-v2";
inline constexpr size_t kMasterSeedSize = 64;

/// Purpose slots of sdn-pq-hd-purpose-v2.
enum class Purpose : uint32_t {
    Authentication = 0,   // ML-DSA-65, 32 B xi seed
    Encryption = 1,       // X25519 + ML-KEM-768, 96 B seed
    Publication = 2,      // ML-DSA-65, 32 B xi seed (publication / licensing)
};

/// Seed size of a purpose slot (32 or 96), or 0 for an unknown purpose.
size_t purpose_seed_size(Purpose purpose) noexcept;

/// HKDF-SHA512(ikm = master_seed, salt = "sdn-pq-hd-v2",
///             info = "account/{a}/purpose/{P}/alg/{alg}/index/0").
/// account must be < 2^31. Returns the seed size written or a negative error.
int32_t derive_seed(const uint8_t* master_seed64, uint32_t account, Purpose purpose,
                    uint8_t* seed_out, size_t seed_cap) noexcept;

/// Public half of the identity: ML-DSA-65 authentication key (1952 B),
/// hybrid encryption key (1216 B), ML-DSA-65 publication key (1952 B).
int32_t derive_public_identity(const uint8_t* master_seed64, uint32_t account,
                               uint8_t* auth_public_out1952,
                               uint8_t* encryption_public_out1216,
                               uint8_t* publication_public_out1952) noexcept;

}  // namespace hd_wallet::sdn::pq

#endif  // HD_WALLET_PQC_H
