package me.karamellabadie.keycloak.pqc;

import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;

import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.prng.SP800SecureRandomBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.models.KeycloakSession;

/**
 * Keycloak SignatureProvider for RFC 10073 composite algorithm id-MLDSA44-ECDSA-P256-SHA256.
 *
 * Uses BouncyCastle's native JCA composite implementation ("MLDSA44-ECDSA-P256-SHA256", OID 1.3.6.1.5.5.7.6.40)
 * and a NIST SP 800-90A FIPS-approved Hash_DRBG(SHA-512) CSPRNG.
 */
public class HybridSignatureProvider implements SignatureProvider {

    public static final String ALGORITHM = "HYBRID_P256_MLDSA44";
    
    /** Standard JCA algorithm name in BouncyCastle. */
    public static final String JCA_ALGORITHM = "MLDSA44-ECDSA-P256-SHA256";

    /** OID for id-MLDSA44-ECDSA-P256-SHA256 (RFC 10073, Section 6). */
    public static final String OID = "1.3.6.1.5.5.7.6.40";

    /** BouncyCastle JCA provider instance. */
    public static final Provider BC_PROVIDER = initProvider();

    /**
     * NIST SP 800-90A Hash_DRBG (SHA-512) with prediction resistance enabled
     * (aligned with BouncyCastle BC-FJA 2.01+ FIPS-approved DRBG construction).
     */
    public static final SecureRandom FIPS_RANDOM = new SP800SecureRandomBuilder(new SecureRandom(), true)
        .buildHash(new SHA512Digest(), null, true);
    
    private final KeycloakSession session;

    public HybridSignatureProvider(KeycloakSession session) {
        this.session = session;
    }

    private static Provider initProvider() {
        Provider existing = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        if (existing != null) {
            return existing;
        }
        BouncyCastleProvider bc = new BouncyCastleProvider();
        Security.addProvider(bc);
        return bc;
    }

    @Override
    public SignatureSignerContext signer() throws SignatureException {
        KeyWrapper activeKey = session.keys().getActiveKey(session.getContext().getRealm(), KeyUse.SIG, ALGORITHM);
        return signer(activeKey);
    }

    @Override
    public SignatureSignerContext signer(KeyWrapper key) throws SignatureException {
        if (key == null || !(key.getPrivateKey() instanceof HybridPrivateKey)) {
            throw new SignatureException("Active key is not a valid HybridPrivateKey for algorithm " + ALGORITHM);
        }
        return new HybridSignatureSignerContext(key);
    }

    @Override
    public SignatureVerifierContext verifier(String keyId) throws VerificationException {
        KeyWrapper key = session.keys().getKey(session.getContext().getRealm(), keyId, KeyUse.SIG, ALGORITHM);
        return verifier(key);
    }

    @Override
    public SignatureVerifierContext verifier(KeyWrapper key) throws VerificationException {
        if (key == null || !(key.getPublicKey() instanceof HybridPublicKey)) {
            throw new VerificationException("Key is not a valid HybridPublicKey for algorithm " + ALGORITHM);
        }
        return new HybridSignatureVerifierContext(key);
    }

    @Override
    public boolean isAsymmetricAlgorithm() {
        return true;
    }

    @Override
    public void close() {
    }
}