/**
 * @file pqc.cpp
 * @brief FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, the hybrid
 *        X25519+ML-KEM-768 KEM (X-Wing combiner), ECIES-PQ and the
 *        sdn-pq-hd-purpose-v2 identity derivation on OpenSSL 3.5.
 *
 * Exception-free: this file is compiled into the pure WASI module, which is
 * built without C++ exceptions.
 */

#include "hd_wallet/pqc.h"

#include "hd_wallet/config.h"
#include "hd_wallet/types.h"

#if HD_WALLET_IS_WASI
#include "hd_wallet/wasi_bridge.h"
#endif

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <array>
#include <cstdio>
#include <cstring>

namespace hd_wallet::pqc {
namespace {

constexpr int32_t kErrInvalidArgument = -static_cast<int32_t>(Error::INVALID_ARGUMENT);
constexpr int32_t kErrInternal = -static_cast<int32_t>(Error::INTERNAL);
constexpr int32_t kErrNoEntropy = -static_cast<int32_t>(Error::NO_ENTROPY);
constexpr int32_t kErrInvalidPublicKey = -static_cast<int32_t>(Error::INVALID_PUBLIC_KEY);
constexpr int32_t kErrVerificationFailed = -static_cast<int32_t>(Error::VERIFICATION_FAILED);

constexpr size_t kX25519Size = 32;
constexpr size_t kAesKeySize = 32;

constexpr char kEciesPqSalt[] = "sdn-ecies-pq-v2";
constexpr char kEciesPqInfo256[] = "x25519-ml-kem-768/aes-256-gcm/hkdf-sha256";
constexpr char kEciesPqInfo384[] = "x25519-ml-kem-768/aes-256-gcm/hkdf-sha384";

void wipe(void* data, size_t size) noexcept {
    if (data != nullptr && size > 0) OPENSSL_cleanse(data, size);
}

struct PkeyCtx {
    EVP_PKEY_CTX* ctx = nullptr;
    ~PkeyCtx() { EVP_PKEY_CTX_free(ctx); }
};
struct Pkey {
    EVP_PKEY* key = nullptr;
    ~Pkey() { EVP_PKEY_free(key); }
};
struct Signature {
    EVP_SIGNATURE* sig = nullptr;
    ~Signature() { EVP_SIGNATURE_free(sig); }
};
struct CipherCtx {
    EVP_CIPHER_CTX* ctx = nullptr;
    ~CipherCtx() { EVP_CIPHER_CTX_free(ctx); }
};
struct Cipher {
    EVP_CIPHER* cipher = nullptr;
    ~Cipher() { EVP_CIPHER_free(cipher); }
};
template <size_t N>
struct SecretBytes {
    std::array<uint8_t, N> bytes{};
    ~SecretBytes() { wipe(bytes.data(), bytes.size()); }
    uint8_t* data() noexcept { return bytes.data(); }
    const uint8_t* data() const noexcept { return bytes.data(); }
    static constexpr size_t size() noexcept { return N; }
};

bool fresh_random(uint8_t* out, size_t size) noexcept {
#if HD_WALLET_IS_WASI
    const int32_t written = WasiBridge::instance().getEntropy(out, size);
    if (written < 0 || static_cast<size_t>(written) != size) {
        wipe(out, size);
        return false;
    }
    return true;
#else
    if (size > static_cast<size_t>(INT32_MAX)) return false;
    return RAND_bytes(out, static_cast<int>(size)) == 1;
#endif
}

/// Deterministic key generation from a FIPS seed parameter.
EVP_PKEY* keygen_from_seed(const char* algorithm, const char* seed_param,
                           const uint8_t* seed, size_t seed_len) noexcept {
    PkeyCtx ctx{EVP_PKEY_CTX_new_from_name(nullptr, algorithm, nullptr)};
    if (ctx.ctx == nullptr || EVP_PKEY_keygen_init(ctx.ctx) != 1) return nullptr;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(seed_param, const_cast<uint8_t*>(seed), seed_len),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_CTX_set_params(ctx.ctx, params) != 1) return nullptr;
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_generate(ctx.ctx, &key) != 1) return nullptr;
    return key;
}

int32_t export_public(EVP_PKEY* key, uint8_t* out, size_t expected, size_t cap) noexcept {
    if (cap < expected) return kErrInvalidArgument;
    size_t written = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out, cap, &written) != 1
        || written != expected) {
        return kErrInternal;
    }
    return static_cast<int32_t>(written);
}

const char* mlkem_name(MlKemLevel level) noexcept {
    switch (level) {
        case MlKemLevel::MlKem768: return "ML-KEM-768";
        case MlKemLevel::MlKem1024: return "ML-KEM-1024";
    }
    return nullptr;
}
size_t mlkem_pk_size(MlKemLevel level) noexcept {
    return level == MlKemLevel::MlKem768 ? kMlKem768PublicKeySize : kMlKem1024PublicKeySize;
}
size_t mlkem_ct_size(MlKemLevel level) noexcept {
    return level == MlKemLevel::MlKem768 ? kMlKem768CiphertextSize : kMlKem1024CiphertextSize;
}

const char* mldsa_name(MlDsaLevel level) noexcept {
    switch (level) {
        case MlDsaLevel::MlDsa65: return "ML-DSA-65";
        case MlDsaLevel::MlDsa87: return "ML-DSA-87";
    }
    return nullptr;
}
size_t mldsa_pk_size(MlDsaLevel level) noexcept {
    return level == MlDsaLevel::MlDsa65 ? kMlDsa65PublicKeySize : kMlDsa87PublicKeySize;
}
size_t mldsa_sig_size(MlDsaLevel level) noexcept {
    return level == MlDsaLevel::MlDsa65 ? kMlDsa65SignatureSize : kMlDsa87SignatureSize;
}

constexpr char kSlhDsaName[] = "SLH-DSA-SHA2-256s";

// ---- X25519 ----
EVP_PKEY* x25519_private(const uint8_t* sk) noexcept {
    return EVP_PKEY_new_raw_private_key_ex(nullptr, "X25519", nullptr, sk, kX25519Size);
}

bool x25519_public(EVP_PKEY* key, uint8_t* out32) noexcept {
    size_t len = kX25519Size;
    return EVP_PKEY_get_raw_public_key(key, out32, &len) == 1 && len == kX25519Size;
}

bool x25519_shared(EVP_PKEY* priv, const uint8_t* peer32, uint8_t* out32) noexcept {
    Pkey peer{EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, peer32, kX25519Size)};
    if (peer.key == nullptr) return false;
    PkeyCtx ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr)};
    if (ctx.ctx == nullptr || EVP_PKEY_derive_init(ctx.ctx) != 1
        || EVP_PKEY_derive_set_peer(ctx.ctx, peer.key) != 1) {
        return false;
    }
    size_t len = kX25519Size;
    // OpenSSL rejects an all-zero X25519 output, as Go's crypto/ecdh does.
    return EVP_PKEY_derive(ctx.ctx, out32, &len) == 1 && len == kX25519Size;
}

bool sha3_256(const uint8_t* const* parts, const size_t* sizes, size_t count,
              uint8_t* out32) noexcept {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return false;
    bool ok = EVP_DigestInit_ex2(ctx, EVP_sha3_256(), nullptr) == 1;
    for (size_t i = 0; ok && i < count; ++i) {
        ok = EVP_DigestUpdate(ctx, parts[i], sizes[i]) == 1;
    }
    unsigned int len = 0;
    ok = ok && EVP_DigestFinal_ex(ctx, out32, &len) == 1 && len == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

/// X-Wing: SHA3-256(ss_M || ss_X || ct_X || pk_X || "\\.//^\\").
bool xwing_combine(const uint8_t* ss_m, const uint8_t* ss_x, const uint8_t* ct_x,
                   const uint8_t* pk_x, uint8_t* out32) noexcept {
    const uint8_t* parts[] = {ss_m, ss_x, ct_x, pk_x, kXWingLabel};
    const size_t sizes[] = {32, 32, 32, 32, sizeof(kXWingLabel)};
    return sha3_256(parts, sizes, 5, out32);
}

bool hkdf(const char* digest, const uint8_t* ikm, size_t ikm_len,
          const uint8_t* salt, size_t salt_len, const uint8_t* info, size_t info_len,
          uint8_t* out, size_t out_len) noexcept {
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (kdf == nullptr) return false;
    EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (ctx == nullptr) return false;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>(digest), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm), ikm_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt), salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<uint8_t*>(info), info_len),
        OSSL_PARAM_construct_end(),
    };
    const bool ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
    EVP_KDF_CTX_free(ctx);
    return ok;
}

int32_t sign_message(EVP_PKEY* key, const char* algorithm, const uint8_t* message,
                     size_t message_len, bool deterministic, uint8_t* out,
                     size_t expected, size_t cap) noexcept {
    if (cap < expected) return kErrInvalidArgument;
    Signature sig{EVP_SIGNATURE_fetch(nullptr, algorithm, nullptr)};
    PkeyCtx ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr)};
    if (sig.sig == nullptr || ctx.ctx == nullptr) return kErrInternal;
    int det = deterministic ? 1 : 0;
    // Hedged signing: FIPS 204 rnd / FIPS 205 opt_rand (32 bytes for ML-DSA and
    // SLH-DSA-SHA2-256s) comes from the wallet's own entropy source (WasiBridge
    // under WASI), passed through OpenSSL's "test-entropy" input, which is that
    // exact value. OpenSSL's internal DRBG cannot seed in the pure WASI build.
    // The context string is left at its FIPS 204 / 205 default: empty.
    SecretBytes<32> rnd;
    if (!deterministic && !fresh_random(rnd.data(), rnd.size())) return kErrNoEntropy;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
        deterministic
            ? OSSL_PARAM_construct_end()
            : OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, rnd.data(),
                                                rnd.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_sign_message_init(ctx.ctx, sig.sig, params) != 1) return kErrInternal;
    size_t len = cap;
    if (EVP_PKEY_sign(ctx.ctx, out, &len, message, message_len) != 1 || len != expected) {
        return kErrInternal;
    }
    return static_cast<int32_t>(len);
}

int32_t verify_message(const char* algorithm, const uint8_t* public_key, size_t public_key_len,
                       const uint8_t* message, size_t message_len, const uint8_t* signature,
                       size_t signature_len) noexcept {
    Pkey key{EVP_PKEY_new_raw_public_key_ex(nullptr, algorithm, nullptr, public_key,
                                            public_key_len)};
    if (key.key == nullptr) return 0;
    Signature sig{EVP_SIGNATURE_fetch(nullptr, algorithm, nullptr)};
    PkeyCtx ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, key.key, nullptr)};
    if (sig.sig == nullptr || ctx.ctx == nullptr
        || EVP_PKEY_verify_message_init(ctx.ctx, sig.sig, nullptr) != 1) {
        return 0;
    }
    return EVP_PKEY_verify(ctx.ctx, signature, signature_len, message, message_len) == 1 ? 1 : 0;
}

bool aes_gcm(bool encrypt, const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
             size_t aad_len, const uint8_t* in, size_t in_len, uint8_t* out,
             uint8_t* tag) noexcept {
    if (in_len > static_cast<size_t>(INT32_MAX) || aad_len > static_cast<size_t>(INT32_MAX)) {
        return false;
    }
    Cipher cipher{EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr)};
    CipherCtx ctx{EVP_CIPHER_CTX_new()};
    if (cipher.cipher == nullptr || ctx.ctx == nullptr) return false;
    int len = 0;
    if (encrypt) {
        if (EVP_EncryptInit_ex2(ctx.ctx, cipher.cipher, key, nonce, nullptr) != 1) return false;
        if (aad_len > 0
            && EVP_EncryptUpdate(ctx.ctx, nullptr, &len, aad, static_cast<int>(aad_len)) != 1) {
            return false;
        }
        if (in_len > 0
            && EVP_EncryptUpdate(ctx.ctx, out, &len, in, static_cast<int>(in_len)) != 1) {
            return false;
        }
        if (EVP_EncryptFinal_ex(ctx.ctx, out + (in_len > 0 ? len : 0), &len) != 1) return false;
        return EVP_CIPHER_CTX_ctrl(ctx.ctx, EVP_CTRL_GCM_GET_TAG,
                                   static_cast<int>(kEciesPqTagSize), tag) == 1;
    }
    if (EVP_DecryptInit_ex2(ctx.ctx, cipher.cipher, key, nonce, nullptr) != 1) return false;
    if (aad_len > 0
        && EVP_DecryptUpdate(ctx.ctx, nullptr, &len, aad, static_cast<int>(aad_len)) != 1) {
        return false;
    }
    if (in_len > 0
        && EVP_DecryptUpdate(ctx.ctx, out, &len, in, static_cast<int>(in_len)) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kEciesPqTagSize),
                            const_cast<uint8_t*>(tag)) != 1) {
        return false;
    }
    return EVP_DecryptFinal_ex(ctx.ctx, out + (in_len > 0 ? len : 0), &len) == 1;
}

bool ecies_key(EciesPqKdf kdf, const uint8_t* shared_secret, uint8_t* key_out) noexcept {
    const char* digest = kdf == EciesPqKdf::HkdfSha256 ? "SHA256" : "SHA384";
    const char* info = kdf == EciesPqKdf::HkdfSha256 ? kEciesPqInfo256 : kEciesPqInfo384;
    return hkdf(digest, shared_secret, kHybridSharedSecretSize,
                reinterpret_cast<const uint8_t*>(kEciesPqSalt), sizeof(kEciesPqSalt) - 1,
                reinterpret_cast<const uint8_t*>(info), std::strlen(info), key_out, kAesKeySize);
}

bool valid_kdf(EciesPqKdf kdf) noexcept {
    return kdf == EciesPqKdf::HkdfSha256 || kdf == EciesPqKdf::HkdfSha384;
}

}  // namespace

// =============================================================================
// ML-KEM
// =============================================================================

int32_t mlkem_keygen(MlKemLevel level, const uint8_t* seed64, uint8_t* public_key_out,
                     size_t public_key_cap) noexcept {
    const char* name = mlkem_name(level);
    if (name == nullptr || seed64 == nullptr || public_key_out == nullptr) {
        wipe(public_key_out, public_key_cap);
        return kErrInvalidArgument;
    }
    Pkey key{keygen_from_seed(name, OSSL_PKEY_PARAM_ML_KEM_SEED, seed64, kMlKemSeedSize)};
    if (key.key == nullptr) return kErrInternal;
    const int32_t result = export_public(key.key, public_key_out, mlkem_pk_size(level),
                                         public_key_cap);
    if (result < 0) wipe(public_key_out, public_key_cap);
    return result;
}

int32_t mlkem_encaps(MlKemLevel level, const uint8_t* public_key, size_t public_key_len,
                     const uint8_t* m32, uint8_t* ciphertext_out, size_t ciphertext_cap,
                     uint8_t* shared_secret_out32) noexcept {
    const char* name = mlkem_name(level);
    auto fail = [&](int32_t code) noexcept {
        wipe(ciphertext_out, ciphertext_cap);
        wipe(shared_secret_out32, kMlKemSharedSecretSize);
        return code;
    };
    if (name == nullptr || public_key == nullptr || ciphertext_out == nullptr
        || shared_secret_out32 == nullptr || ciphertext_cap < mlkem_ct_size(level)) {
        return fail(kErrInvalidArgument);
    }
    if (public_key_len != mlkem_pk_size(level)) return fail(kErrInvalidPublicKey);
    // FIPS 203 7.2 encapsulation-key check (modulus check) runs in the import.
    Pkey key{EVP_PKEY_new_raw_public_key_ex(nullptr, name, nullptr, public_key, public_key_len)};
    if (key.key == nullptr) return fail(kErrInvalidPublicKey);
    PkeyCtx ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, key.key, nullptr)};
    if (ctx.ctx == nullptr) return fail(kErrInternal);
    SecretBytes<kMlKemEncapsRandomSize> m;
    if (m32 != nullptr) {
        std::memcpy(m.data(), m32, m.size());
    } else if (!fresh_random(m.data(), m.size())) {
        return fail(kErrNoEntropy);
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m.data(), m.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_encapsulate_init(ctx.ctx, params) != 1) return fail(kErrInternal);
    size_t ct_len = ciphertext_cap;
    size_t ss_len = kMlKemSharedSecretSize;
    if (EVP_PKEY_encapsulate(ctx.ctx, ciphertext_out, &ct_len, shared_secret_out32, &ss_len) != 1
        || ct_len != mlkem_ct_size(level) || ss_len != kMlKemSharedSecretSize) {
        return fail(kErrInternal);
    }
    return static_cast<int32_t>(ct_len);
}

int32_t mlkem_decaps(MlKemLevel level, const uint8_t* seed64, const uint8_t* ciphertext,
                     size_t ciphertext_len, uint8_t* shared_secret_out32) noexcept {
    const char* name = mlkem_name(level);
    if (name == nullptr || seed64 == nullptr || ciphertext == nullptr
        || shared_secret_out32 == nullptr || ciphertext_len != mlkem_ct_size(level)) {
        wipe(shared_secret_out32, shared_secret_out32 ? kMlKemSharedSecretSize : 0);
        return kErrInvalidArgument;
    }
    Pkey key{keygen_from_seed(name, OSSL_PKEY_PARAM_ML_KEM_SEED, seed64, kMlKemSeedSize)};
    PkeyCtx ctx{key.key ? EVP_PKEY_CTX_new_from_pkey(nullptr, key.key, nullptr) : nullptr};
    size_t ss_len = kMlKemSharedSecretSize;
    // FIPS 203 implicit rejection: a tampered ciphertext yields a pseudorandom secret.
    if (ctx.ctx == nullptr || EVP_PKEY_decapsulate_init(ctx.ctx, nullptr) != 1
        || EVP_PKEY_decapsulate(ctx.ctx, shared_secret_out32, &ss_len, ciphertext,
                                ciphertext_len) != 1
        || ss_len != kMlKemSharedSecretSize) {
        wipe(shared_secret_out32, kMlKemSharedSecretSize);
        return kErrInternal;
    }
    return static_cast<int32_t>(ss_len);
}

// =============================================================================
// Hybrid X25519 + ML-KEM-768 (X-Wing combiner, SDS v1.318.0 wire order)
// =============================================================================

int32_t hybrid_keygen(const uint8_t* seed96, uint8_t* public_key_out,
                      size_t public_key_cap) noexcept {
    if (seed96 == nullptr || public_key_out == nullptr
        || public_key_cap < kHybridPublicKeySize) {
        wipe(public_key_out, public_key_cap);
        return kErrInvalidArgument;
    }
    Pkey x{x25519_private(seed96)};
    if (x.key == nullptr || !x25519_public(x.key, public_key_out)) {
        wipe(public_key_out, public_key_cap);
        return kErrInternal;
    }
    const int32_t result = mlkem_keygen(MlKemLevel::MlKem768, seed96 + kX25519Size,
                                        public_key_out + kX25519Size,
                                        public_key_cap - kX25519Size);
    if (result < 0) {
        wipe(public_key_out, public_key_cap);
        return result;
    }
    return static_cast<int32_t>(kHybridPublicKeySize);
}

int32_t hybrid_encaps(const uint8_t* public_key, size_t public_key_len,
                      const uint8_t* eseed64, uint8_t* ciphertext_out, size_t ciphertext_cap,
                      uint8_t* shared_secret_out32) noexcept {
    auto fail = [&](int32_t code) noexcept {
        wipe(ciphertext_out, ciphertext_cap);
        wipe(shared_secret_out32, shared_secret_out32 ? kHybridSharedSecretSize : 0);
        return code;
    };
    if (public_key == nullptr || ciphertext_out == nullptr || shared_secret_out32 == nullptr
        || ciphertext_cap < kHybridCiphertextSize) {
        return fail(kErrInvalidArgument);
    }
    if (public_key_len != kHybridPublicKeySize) return fail(kErrInvalidPublicKey);
    SecretBytes<kHybridEncapsRandomSize> eseed;
    if (eseed64 != nullptr) {
        std::memcpy(eseed.data(), eseed64, eseed.size());
    } else if (!fresh_random(eseed.data(), eseed.size())) {
        return fail(kErrNoEntropy);
    }
    const uint8_t* pk_x = public_key;
    const uint8_t* pk_m = public_key + kX25519Size;
    uint8_t* ct_x = ciphertext_out;
    uint8_t* ct_m = ciphertext_out + kX25519Size;

    SecretBytes<32> ss_m;
    const int32_t kem = mlkem_encaps(MlKemLevel::MlKem768, pk_m, kMlKem768PublicKeySize,
                                     eseed.data(), ct_m, ciphertext_cap - kX25519Size,
                                     ss_m.data());
    if (kem < 0) return fail(kem == kErrInvalidPublicKey ? kErrInvalidPublicKey : kem);

    Pkey eph{x25519_private(eseed.data() + kMlKemEncapsRandomSize)};
    SecretBytes<32> ss_x;
    if (eph.key == nullptr || !x25519_public(eph.key, ct_x)) return fail(kErrInternal);
    if (!x25519_shared(eph.key, pk_x, ss_x.data())) return fail(kErrInvalidPublicKey);
    if (!xwing_combine(ss_m.data(), ss_x.data(), ct_x, pk_x, shared_secret_out32)) {
        return fail(kErrInternal);
    }
    return static_cast<int32_t>(kHybridCiphertextSize);
}

int32_t hybrid_decaps(const uint8_t* seed96, const uint8_t* ciphertext, size_t ciphertext_len,
                      uint8_t* shared_secret_out32) noexcept {
    auto fail = [&](int32_t code) noexcept {
        wipe(shared_secret_out32, shared_secret_out32 ? kHybridSharedSecretSize : 0);
        return code;
    };
    if (seed96 == nullptr || ciphertext == nullptr || shared_secret_out32 == nullptr
        || ciphertext_len != kHybridCiphertextSize) {
        return fail(kErrInvalidArgument);
    }
    const uint8_t* ct_x = ciphertext;
    const uint8_t* ct_m = ciphertext + kX25519Size;
    SecretBytes<32> ss_m;
    const int32_t kem = mlkem_decaps(MlKemLevel::MlKem768, seed96 + kX25519Size, ct_m,
                                     kMlKem768CiphertextSize, ss_m.data());
    if (kem < 0) return fail(kem);
    Pkey x{x25519_private(seed96)};
    std::array<uint8_t, 32> pk_x{};
    SecretBytes<32> ss_x;
    if (x.key == nullptr || !x25519_public(x.key, pk_x.data())) return fail(kErrInternal);
    if (!x25519_shared(x.key, ct_x, ss_x.data())) return fail(kErrInvalidArgument);
    if (!xwing_combine(ss_m.data(), ss_x.data(), ct_x, pk_x.data(), shared_secret_out32)) {
        return fail(kErrInternal);
    }
    return static_cast<int32_t>(kHybridSharedSecretSize);
}

// =============================================================================
// ECIES-PQ
// =============================================================================

int32_t ecies_pq_encrypt(const uint8_t* public_key, size_t public_key_len, EciesPqKdf kdf,
                         const uint8_t* aad, size_t aad_len, const uint8_t* plaintext,
                         size_t plaintext_len, uint8_t* out, size_t out_cap) noexcept {
    auto fail = [&](int32_t code) noexcept {
        wipe(out, out_cap);
        return code;
    };
    if (!valid_kdf(kdf) || public_key == nullptr || out == nullptr
        || (aad == nullptr && aad_len != 0) || (plaintext == nullptr && plaintext_len != 0)
        || plaintext_len > static_cast<size_t>(INT32_MAX) - kEciesPqOverhead
        || out_cap < plaintext_len + kEciesPqOverhead) {
        return fail(kErrInvalidArgument);
    }
    SecretBytes<32> shared;
    const int32_t kem = hybrid_encaps(public_key, public_key_len, nullptr, out,
                                      kHybridCiphertextSize, shared.data());
    if (kem < 0) return fail(kem);
    SecretBytes<kAesKeySize> key;
    uint8_t* nonce = out + kHybridCiphertextSize;
    uint8_t* body = nonce + kEciesPqNonceSize;
    if (!ecies_key(kdf, shared.data(), key.data())) return fail(kErrInternal);
    if (!fresh_random(nonce, kEciesPqNonceSize)) return fail(kErrNoEntropy);
    if (!aes_gcm(true, key.data(), nonce, aad, aad_len, plaintext, plaintext_len, body,
                 body + plaintext_len)) {
        return fail(kErrInternal);
    }
    return static_cast<int32_t>(plaintext_len + kEciesPqOverhead);
}

int32_t ecies_pq_decrypt(const uint8_t* seed96, EciesPqKdf kdf, const uint8_t* aad,
                         size_t aad_len, const uint8_t* envelope, size_t envelope_len,
                         uint8_t* plaintext_out, size_t plaintext_cap) noexcept {
    auto fail = [&](int32_t code) noexcept {
        wipe(plaintext_out, plaintext_cap);
        return code;
    };
    if (!valid_kdf(kdf) || seed96 == nullptr || envelope == nullptr
        || (aad == nullptr && aad_len != 0) || envelope_len < kEciesPqOverhead
        || envelope_len > static_cast<size_t>(INT32_MAX)) {
        return fail(kErrInvalidArgument);
    }
    const size_t body_len = envelope_len - kEciesPqOverhead;
    if ((plaintext_out == nullptr && body_len != 0) || plaintext_cap < body_len) {
        return fail(kErrInvalidArgument);
    }
    SecretBytes<32> shared;
    const int32_t kem = hybrid_decaps(seed96, envelope, kHybridCiphertextSize, shared.data());
    if (kem < 0) return fail(kErrVerificationFailed);
    SecretBytes<kAesKeySize> key;
    if (!ecies_key(kdf, shared.data(), key.data())) return fail(kErrInternal);
    const uint8_t* nonce = envelope + kHybridCiphertextSize;
    const uint8_t* body = nonce + kEciesPqNonceSize;
    uint8_t* tag = const_cast<uint8_t*>(body + body_len);
    if (!aes_gcm(false, key.data(), nonce, aad, aad_len, body, body_len, plaintext_out, tag)) {
        return fail(kErrVerificationFailed);
    }
    return static_cast<int32_t>(body_len);
}

// =============================================================================
// ML-DSA
// =============================================================================

int32_t mldsa_keygen(MlDsaLevel level, const uint8_t* seed32, uint8_t* public_key_out,
                     size_t public_key_cap) noexcept {
    const char* name = mldsa_name(level);
    if (name == nullptr || seed32 == nullptr || public_key_out == nullptr) {
        wipe(public_key_out, public_key_cap);
        return kErrInvalidArgument;
    }
    Pkey key{keygen_from_seed(name, OSSL_PKEY_PARAM_ML_DSA_SEED, seed32, kMlDsaSeedSize)};
    if (key.key == nullptr) return kErrInternal;
    const int32_t result = export_public(key.key, public_key_out, mldsa_pk_size(level),
                                         public_key_cap);
    if (result < 0) wipe(public_key_out, public_key_cap);
    return result;
}

int32_t mldsa_sign(MlDsaLevel level, const uint8_t* seed32, const uint8_t* message,
                   size_t message_len, bool deterministic, uint8_t* signature_out,
                   size_t signature_cap) noexcept {
    const char* name = mldsa_name(level);
    if (name == nullptr || seed32 == nullptr || signature_out == nullptr
        || (message == nullptr && message_len != 0)) {
        wipe(signature_out, signature_cap);
        return kErrInvalidArgument;
    }
    static const uint8_t kEmpty = 0;
    Pkey key{keygen_from_seed(name, OSSL_PKEY_PARAM_ML_DSA_SEED, seed32, kMlDsaSeedSize)};
    const int32_t result = key.key == nullptr
        ? kErrInternal
        : sign_message(key.key, name, message ? message : &kEmpty, message_len, deterministic,
                       signature_out, mldsa_sig_size(level), signature_cap);
    if (result < 0) wipe(signature_out, signature_cap);
    return result;
}

int32_t mldsa_verify(MlDsaLevel level, const uint8_t* public_key, size_t public_key_len,
                     const uint8_t* message, size_t message_len, const uint8_t* signature,
                     size_t signature_len) noexcept {
    const char* name = mldsa_name(level);
    if (name == nullptr || public_key == nullptr || signature == nullptr
        || (message == nullptr && message_len != 0)
        || public_key_len != mldsa_pk_size(level) || signature_len != mldsa_sig_size(level)) {
        return 0;
    }
    static const uint8_t kEmpty = 0;
    return verify_message(name, public_key, public_key_len, message ? message : &kEmpty,
                          message_len, signature, signature_len);
}

// =============================================================================
// SLH-DSA-SHA2-256s
// =============================================================================

int32_t slhdsa_keygen(const uint8_t* seed96, uint8_t* public_key_out,
                      size_t public_key_cap) noexcept {
    if (seed96 == nullptr || public_key_out == nullptr) {
        wipe(public_key_out, public_key_cap);
        return kErrInvalidArgument;
    }
    Pkey key{keygen_from_seed(kSlhDsaName, OSSL_PKEY_PARAM_SLH_DSA_SEED, seed96,
                              kSlhDsaSeedSize)};
    if (key.key == nullptr) return kErrInternal;
    const int32_t result = export_public(key.key, public_key_out, kSlhDsaPublicKeySize,
                                         public_key_cap);
    if (result < 0) wipe(public_key_out, public_key_cap);
    return result;
}

int32_t slhdsa_sign(const uint8_t* seed96, const uint8_t* message, size_t message_len,
                    bool deterministic, uint8_t* signature_out, size_t signature_cap) noexcept {
    if (seed96 == nullptr || signature_out == nullptr
        || (message == nullptr && message_len != 0)) {
        wipe(signature_out, signature_cap);
        return kErrInvalidArgument;
    }
    static const uint8_t kEmpty = 0;
    Pkey key{keygen_from_seed(kSlhDsaName, OSSL_PKEY_PARAM_SLH_DSA_SEED, seed96,
                              kSlhDsaSeedSize)};
    const int32_t result = key.key == nullptr
        ? kErrInternal
        : sign_message(key.key, kSlhDsaName, message ? message : &kEmpty, message_len,
                       deterministic, signature_out, kSlhDsaSignatureSize, signature_cap);
    if (result < 0) wipe(signature_out, signature_cap);
    return result;
}

int32_t slhdsa_verify(const uint8_t* public_key, size_t public_key_len, const uint8_t* message,
                      size_t message_len, const uint8_t* signature,
                      size_t signature_len) noexcept {
    if (public_key == nullptr || signature == nullptr || (message == nullptr && message_len != 0)
        || public_key_len != kSlhDsaPublicKeySize || signature_len != kSlhDsaSignatureSize) {
        return 0;
    }
    static const uint8_t kEmpty = 0;
    return verify_message(kSlhDsaName, public_key, public_key_len, message ? message : &kEmpty,
                          message_len, signature, signature_len);
}

}  // namespace hd_wallet::pqc

// =============================================================================
// sdn-pq-hd-purpose-v2
// =============================================================================

namespace hd_wallet::sdn::pq {
namespace {

const char* purpose_algorithm(Purpose purpose) noexcept {
    switch (purpose) {
        case Purpose::Authentication: return "ml-dsa-65";
        case Purpose::Encryption: return "x25519-ml-kem-768";
        case Purpose::Publication: return "ml-dsa-65";
    }
    return nullptr;
}

}  // namespace

size_t purpose_seed_size(Purpose purpose) noexcept {
    switch (purpose) {
        case Purpose::Authentication: return pqc::kMlDsaSeedSize;
        case Purpose::Encryption: return pqc::kHybridSeedSize;
        case Purpose::Publication: return pqc::kMlDsaSeedSize;
    }
    return 0;
}

int32_t derive_seed(const uint8_t* master_seed64, uint32_t account, Purpose purpose,
                    uint8_t* seed_out, size_t seed_cap) noexcept {
    const char* algorithm = purpose_algorithm(purpose);
    const size_t size = purpose_seed_size(purpose);
    if (master_seed64 == nullptr || seed_out == nullptr || algorithm == nullptr
        || account >= 0x80000000u || seed_cap < size) {
        if (seed_out != nullptr) OPENSSL_cleanse(seed_out, seed_cap);
        return -static_cast<int32_t>(Error::INVALID_ARGUMENT);
    }
    char info[96];
    const int info_len = std::snprintf(info, sizeof(info),
                                       "account/%u/purpose/%u/alg/%s/index/0", account,
                                       static_cast<unsigned>(purpose), algorithm);
    if (info_len <= 0 || static_cast<size_t>(info_len) >= sizeof(info)) {
        OPENSSL_cleanse(seed_out, seed_cap);
        return -static_cast<int32_t>(Error::INTERNAL);
    }
    if (!pqc::hkdf("SHA512", master_seed64, kMasterSeedSize,
                   reinterpret_cast<const uint8_t*>(kHkdfSalt.data()), kHkdfSalt.size(),
                   reinterpret_cast<const uint8_t*>(info), static_cast<size_t>(info_len),
                   seed_out, size)) {
        OPENSSL_cleanse(seed_out, seed_cap);
        return -static_cast<int32_t>(Error::KEY_DERIVATION_FAILED);
    }
    return static_cast<int32_t>(size);
}

int32_t derive_public_identity(const uint8_t* master_seed64, uint32_t account,
                               uint8_t* auth_public_out1952,
                               uint8_t* encryption_public_out1216,
                               uint8_t* publication_public_out1952) noexcept {
    auto clear = [&]() noexcept {
        if (auth_public_out1952) OPENSSL_cleanse(auth_public_out1952, pqc::kMlDsa65PublicKeySize);
        if (encryption_public_out1216) {
            OPENSSL_cleanse(encryption_public_out1216, pqc::kHybridPublicKeySize);
        }
        if (publication_public_out1952) {
            OPENSSL_cleanse(publication_public_out1952, pqc::kMlDsa65PublicKeySize);
        }
    };
    if (master_seed64 == nullptr || auth_public_out1952 == nullptr
        || encryption_public_out1216 == nullptr || publication_public_out1952 == nullptr) {
        clear();
        return -static_cast<int32_t>(Error::INVALID_ARGUMENT);
    }
    pqc::SecretBytes<pqc::kHybridSeedSize> seed;
    int32_t result = derive_seed(master_seed64, account, Purpose::Authentication, seed.data(),
                                 seed.size());
    if (result >= 0) {
        result = pqc::mldsa_keygen(pqc::MlDsaLevel::MlDsa65, seed.data(), auth_public_out1952,
                                   pqc::kMlDsa65PublicKeySize);
    }
    if (result >= 0) {
        result = derive_seed(master_seed64, account, Purpose::Encryption, seed.data(),
                             seed.size());
    }
    if (result >= 0) {
        result = pqc::hybrid_keygen(seed.data(), encryption_public_out1216,
                                    pqc::kHybridPublicKeySize);
    }
    if (result >= 0) {
        result = derive_seed(master_seed64, account, Purpose::Publication, seed.data(),
                             seed.size());
    }
    if (result >= 0) {
        result = pqc::mldsa_keygen(pqc::MlDsaLevel::MlDsa65, seed.data(),
                                   publication_public_out1952, pqc::kMlDsa65PublicKeySize);
    }
    if (result < 0) {
        clear();
        return result;
    }
    return 0;
}

}  // namespace hd_wallet::sdn::pq

// =============================================================================
// C ABI (native, browser WASM, WASI)
// =============================================================================

namespace {
using namespace hd_wallet::pqc;

bool mlkem_level(int32_t level, MlKemLevel* out) noexcept {
    if (level == 768) { *out = MlKemLevel::MlKem768; return true; }
    if (level == 1024) { *out = MlKemLevel::MlKem1024; return true; }
    return false;
}
bool mldsa_level(int32_t level, MlDsaLevel* out) noexcept {
    if (level == 65) { *out = MlDsaLevel::MlDsa65; return true; }
    if (level == 87) { *out = MlDsaLevel::MlDsa87; return true; }
    return false;
}
bool kdf_of(int32_t bits, EciesPqKdf* out) noexcept {
    if (bits == 256) { *out = EciesPqKdf::HkdfSha256; return true; }
    if (bits == 384) { *out = EciesPqKdf::HkdfSha384; return true; }
    return false;
}
constexpr int32_t kAbiInvalid = -static_cast<int32_t>(hd_wallet::Error::INVALID_ARGUMENT);
}  // namespace

extern "C" {

HD_WALLET_EXPORT int32_t hd_pq_mlkem_keygen(int32_t level, const uint8_t* seed64,
                                            uint8_t* pk_out, size_t pk_cap) {
    MlKemLevel l;
    if (!mlkem_level(level, &l)) {
        if (pk_out) OPENSSL_cleanse(pk_out, pk_cap);
        return kAbiInvalid;
    }
    return mlkem_keygen(l, seed64, pk_out, pk_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_mlkem_encaps(int32_t level, const uint8_t* pk, size_t pk_len,
                                            const uint8_t* m32, uint8_t* ct_out, size_t ct_cap,
                                            uint8_t* ss_out32) {
    MlKemLevel l;
    if (!mlkem_level(level, &l)) {
        if (ct_out) OPENSSL_cleanse(ct_out, ct_cap);
        if (ss_out32) OPENSSL_cleanse(ss_out32, 32);
        return kAbiInvalid;
    }
    return mlkem_encaps(l, pk, pk_len, m32, ct_out, ct_cap, ss_out32);
}

HD_WALLET_EXPORT int32_t hd_pq_mlkem_decaps(int32_t level, const uint8_t* seed64,
                                            const uint8_t* ct, size_t ct_len,
                                            uint8_t* ss_out32) {
    MlKemLevel l;
    if (!mlkem_level(level, &l)) {
        if (ss_out32) OPENSSL_cleanse(ss_out32, 32);
        return kAbiInvalid;
    }
    return mlkem_decaps(l, seed64, ct, ct_len, ss_out32);
}

HD_WALLET_EXPORT int32_t hd_pq_hybrid_keygen(const uint8_t* seed96, uint8_t* pk_out,
                                             size_t pk_cap) {
    return hybrid_keygen(seed96, pk_out, pk_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_hybrid_encaps(const uint8_t* pk, size_t pk_len,
                                             const uint8_t* eseed64, uint8_t* ct_out,
                                             size_t ct_cap, uint8_t* ss_out32) {
    return hybrid_encaps(pk, pk_len, eseed64, ct_out, ct_cap, ss_out32);
}

HD_WALLET_EXPORT int32_t hd_pq_hybrid_decaps(const uint8_t* seed96, const uint8_t* ct,
                                             size_t ct_len, uint8_t* ss_out32) {
    return hybrid_decaps(seed96, ct, ct_len, ss_out32);
}

HD_WALLET_EXPORT int32_t hd_pq_ecies_encrypt(const uint8_t* pk, size_t pk_len, int32_t kdf_bits,
                                             const uint8_t* aad, size_t aad_len,
                                             const uint8_t* pt, size_t pt_len, uint8_t* out,
                                             size_t out_cap) {
    EciesPqKdf kdf;
    if (!kdf_of(kdf_bits, &kdf)) {
        if (out) OPENSSL_cleanse(out, out_cap);
        return kAbiInvalid;
    }
    return ecies_pq_encrypt(pk, pk_len, kdf, aad, aad_len, pt, pt_len, out, out_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_ecies_decrypt(const uint8_t* seed96, int32_t kdf_bits,
                                             const uint8_t* aad, size_t aad_len,
                                             const uint8_t* env, size_t env_len,
                                             uint8_t* pt_out, size_t pt_cap) {
    EciesPqKdf kdf;
    if (!kdf_of(kdf_bits, &kdf)) {
        if (pt_out) OPENSSL_cleanse(pt_out, pt_cap);
        return kAbiInvalid;
    }
    return ecies_pq_decrypt(seed96, kdf, aad, aad_len, env, env_len, pt_out, pt_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_mldsa_keygen(int32_t level, const uint8_t* seed32,
                                            uint8_t* pk_out, size_t pk_cap) {
    MlDsaLevel l;
    if (!mldsa_level(level, &l)) {
        if (pk_out) OPENSSL_cleanse(pk_out, pk_cap);
        return kAbiInvalid;
    }
    return mldsa_keygen(l, seed32, pk_out, pk_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_mldsa_sign(int32_t level, const uint8_t* seed32,
                                          const uint8_t* msg, size_t msg_len,
                                          int32_t deterministic, uint8_t* sig_out,
                                          size_t sig_cap) {
    MlDsaLevel l;
    if (!mldsa_level(level, &l) || (deterministic != 0 && deterministic != 1)) {
        if (sig_out) OPENSSL_cleanse(sig_out, sig_cap);
        return kAbiInvalid;
    }
    return mldsa_sign(l, seed32, msg, msg_len, deterministic == 1, sig_out, sig_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_mldsa_verify(int32_t level, const uint8_t* pk, size_t pk_len,
                                            const uint8_t* msg, size_t msg_len,
                                            const uint8_t* sig, size_t sig_len) {
    MlDsaLevel l;
    if (!mldsa_level(level, &l)) return 0;
    return mldsa_verify(l, pk, pk_len, msg, msg_len, sig, sig_len);
}

HD_WALLET_EXPORT int32_t hd_pq_slhdsa_keygen(const uint8_t* seed96, uint8_t* pk_out,
                                             size_t pk_cap) {
    return slhdsa_keygen(seed96, pk_out, pk_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_slhdsa_sign(const uint8_t* seed96, const uint8_t* msg,
                                           size_t msg_len, int32_t deterministic,
                                           uint8_t* sig_out, size_t sig_cap) {
    if (deterministic != 0 && deterministic != 1) {
        if (sig_out) OPENSSL_cleanse(sig_out, sig_cap);
        return kAbiInvalid;
    }
    return slhdsa_sign(seed96, msg, msg_len, deterministic == 1, sig_out, sig_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_slhdsa_verify(const uint8_t* pk, size_t pk_len,
                                             const uint8_t* msg, size_t msg_len,
                                             const uint8_t* sig, size_t sig_len) {
    return slhdsa_verify(pk, pk_len, msg, msg_len, sig, sig_len);
}

HD_WALLET_EXPORT int32_t hd_pq_sdn_v2_derive_seed(const uint8_t* master_seed64,
                                                  uint32_t account, uint32_t purpose,
                                                  uint8_t* seed_out, size_t seed_cap) {
    if (purpose > 2) {
        if (seed_out) OPENSSL_cleanse(seed_out, seed_cap);
        return kAbiInvalid;
    }
    return hd_wallet::sdn::pq::derive_seed(master_seed64, account,
                                           static_cast<hd_wallet::sdn::pq::Purpose>(purpose),
                                           seed_out, seed_cap);
}

HD_WALLET_EXPORT int32_t hd_pq_sdn_v2_public_identity(const uint8_t* master_seed64,
                                                      uint32_t account, uint8_t* auth_pk_out,
                                                      uint8_t* enc_pk_out,
                                                      uint8_t* pub_pk_out) {
    return hd_wallet::sdn::pq::derive_public_identity(master_seed64, account, auth_pk_out,
                                                      enc_pk_out, pub_pk_out);
}

}  // extern "C"
