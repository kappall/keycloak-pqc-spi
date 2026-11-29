package me.karamellabadie.keycloak.pqc;

import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureException;

import java.security.Signature;

/**
 * Signs JWS inputs using BouncyCastle's native RFC 10073 JCA implementation of
 * {@code id-MLDSA44-ECDSA-P256-SHA256} ({@link HybridSignatureProvider#JCA_ALGORITHM})
 * with a FIPS-approved SP 800-90A DRBG ({@link HybridSignatureProvider#FIPS_RANDOM}).
 */
public class HybridSignatureSignerContext implements SignatureSignerContext {

    public static final int MLDSA_SIGNATURE_LENGTH = 2420;

    private final String kid;
    private final HybridPrivateKey privateKey;

    public HybridSignatureSignerContext(KeyWrapper key) {
        if (key == null || !(key.getPrivateKey() instanceof HybridPrivateKey hpk)) {
            throw new IllegalArgumentException("KeyWrapper must contain a HybridPrivateKey");
        }
        this.kid = key.getKid();
        this.privateKey = hpk;
    }

    @Override
    public String getKid() {
        return kid;
    }

    @Override
    public String getAlgorithm() {
        return HybridSignatureProvider.ALGORITHM;
    }

    @Override
    public String getHashAlgorithm() {
        return "SHA-256"; 
    }

    @Override
    public byte[] sign(byte[] data) throws SignatureException {
        try {
            Signature signer = Signature.getInstance(
                HybridSignatureProvider.JCA_ALGORITHM, HybridSignatureProvider.BC_PROVIDER);
            signer.initSign(privateKey.getCompositePrivateKey(), HybridSignatureProvider.FIPS_RANDOM);
            signer.update(data);
            return signer.sign();
        } catch (Exception e) {
            throw new SignatureException("Failed to generate Hybrid PQC signature", e);
        }
    }
}
