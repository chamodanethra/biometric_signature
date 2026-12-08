package com.visionflutter.biometric_signature

enum class KeyMode {
    RSA,
    EC_SIGN_ONLY,
    HYBRID_EC,

    /** An ML-DSA signing key. It can only sign. */
    ML_DSA
}
