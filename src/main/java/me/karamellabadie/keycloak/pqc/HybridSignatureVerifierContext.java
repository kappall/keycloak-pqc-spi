package me.karamellabadie.keycloak.pqc;

import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureVerifierContext;

import java.security.Signature;
import java.security.SignatureException;

/**
 * Verifies RFC 10073 {@code id-MLDSA44-ECDSA-P256-SHA256} composite signatures using
 * BouncyCastle's native JCA {@link Signature} implementation.
 */
public class HybridSignatureVerifierContext implements SignatureVerifierContext {

    private final String kid;
    private final HybridPublicKey publicKey;

    public HybridSignatureVerifierContext(KeyWrapper key) {
        if (key == null || !(key.getPublicKey() instanceof HybridPublicKey hpk)) {
            throw new IllegalArgumentException("KeyWrapper must contain a HybridPublicKey");
        }
        this.kid = key.getKid();
        this.publicKey = hpk;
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
    public boolean verify(byte[] data, byte[] signature) throws VerificationException {
        if (signature == null || signature.length < HybridSignatureSignerContext.MLDSA_SIGNATURE_LENGTH) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(
                HybridSignatureProvider.JCA_ALGORITHM, HybridSignatureProvider.BC_PROVIDER);
                verifier.initVerify(publicKey.getCompositePublicKey());
                verifier.update(data);
                return verifier.verify(signature);
        } catch (SignatureException malformed) {
            return false;
        } catch (Exception e) {
            throw new VerificationException("Failed during hybrid signature verification", e);
        }
    }
}
