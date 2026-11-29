package me.karamellabadie.keycloak.pqc;

import org.keycloak.common.util.KeyUtils;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;

import java.security.GeneralSecurityException;
import java.util.stream.Stream;

/**
 * Keycloak KeyProvider exposing the RFC 10073 composite key pair (ML-DSA-44 + ECDSA P-256)
 * configured in the realm's {@link ComponentModel}.
 */
public class HybridKeyProvider implements KeyProvider {
    
    private final KeyWrapper keyWrapper;

    public HybridKeyProvider(ComponentModel model) {
        try {
            HybridPrivateKey privateKey = HybridPrivateKey.fromPkcs8Base64(
                model.get(HybridKeyProviderFactory.PRIVATE_KEY));
            HybridPublicKey publicKey = privateKey.getPublicKey();

            String configuredKid = model.get(HybridKeyProviderFactory.KID);
            String kid = (configuredKid == null || configuredKid.isBlank())
                ? KeyUtils.createKeyId(publicKey)
                : configuredKid;

            KeyWrapper wrapper = new KeyWrapper();
            wrapper.setProviderId(model.getId());
            wrapper.setProviderPriority(model.get(Attributes.PRIORITY_KEY, 0L));
            wrapper.setKid(kid);
            wrapper.setAlgorithm(HybridSignatureProvider.ALGORITHM);
            wrapper.setStatus(KeyStatus.from(
                model.get(Attributes.ACTIVE_KEY, true),
                model.get(Attributes.ENABLED_KEY, true)));
            wrapper.setType("HYBRID");
            wrapper.setUse(KeyUse.SIG);
            wrapper.setPrivateKey(privateKey);
            wrapper.setPublicKey(publicKey);
            this.keyWrapper = wrapper;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalStateException("Failed to load Hybrid PQC key from component " + model.getId(), e);
        }
    }

    @Override
    public Stream<KeyWrapper> getKeysStream() {
        return Stream.of(this.keyWrapper);
    }

    @Override
    public void close() {
    }
}