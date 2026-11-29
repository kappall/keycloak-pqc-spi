package me.karamellabadie.keycloak.pqc;

import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.security.GeneralSecurityException;
import java.util.List;

public class HybridKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "hybrid-pqc-key-provider";

    public static final String KID = "kid";

    /** Base64 RFC 10073 PKCS#8 OneAsymmetricKey (32-byte ML-DSA seed || RFC 5915 ECPrivateKey). */
    public static final String PRIVATE_KEY = "privateKey";

    private static final String MASKED_SECRET = "**********";

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        if (!isSet(model.get(PRIVATE_KEY))) {
            RealmModel realm = session != null && session.getContext() != null
                ? session.getContext().getRealm()
                : null;
            validateConfiguration(session, realm, model);
            if (realm != null) {
                realm.updateComponent(model);
            }
        }
        return new HybridKeyProvider(model);
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getHelpText() {
        return "Hybrid Post-Quantum Cryptography Key Provider (ECDSA P-256 + ML-DSA-44 via standard JCA)";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
            .property(Attributes.PRIORITY_PROPERTY)
            .property(Attributes.ENABLED_PROPERTY)
            .property(Attributes.ACTIVE_PROPERTY)
            .property()
                .name(KID).label("Key ID")
                .helpText("Key ID of the hybrid key pair. Leave empty to derive it from the public key.")
                .type(ProviderConfigProperty.STRING_TYPE).add()
            .property()
                .name(PRIVATE_KEY).label("Composite PKCS#8 private key")
                .helpText("Auto-generated RFC 10073 PKCS#8 OneAsymmetricKey (base64). Leave empty to generate a new key")
                .type(ProviderConfigProperty.PASSWORD).add()
            .build();
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model)
            throws ComponentValidationException {
        String priv = model.get(PRIVATE_KEY);
        if (!isSet(priv)) {
            try {
                HybridPrivateKey generated = HybridPrivateKey.generate();
                model.put(PRIVATE_KEY, generated.toPkcs8Base64());
            } catch (GeneralSecurityException e) {
                throw new ComponentValidationException("Failed to generate hybrid key material", e);
            }
        } else if (!MASKED_SECRET.equals(priv)) {
            try {
                HybridPrivateKey.fromPkcs8Base64(priv);
            } catch (Exception e) {
                throw new ComponentValidationException("Invalid hybrid key material: " + e.getMessage(), e);
            }
        }
    }

    private static boolean isSet(String value) {
        return value != null && !value.isBlank();
    }
}
