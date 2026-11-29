package me.karamellabadie.keycloak.pqc;

import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class HybridSignatureProviderFactory implements SignatureProviderFactory {

    @Override
    public SignatureProvider create(KeycloakSession session) {
        return new HybridSignatureProvider(session);
    }

    @Override
    public String getId() {
        return HybridSignatureProvider.ALGORITHM;
    }

    @Override
    public void init(org.keycloak.Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}
