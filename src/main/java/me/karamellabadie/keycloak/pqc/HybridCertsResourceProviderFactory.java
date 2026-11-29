package me.karamellabadie.keycloak.pqc;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/**
 * Factory for the /pqc-certs REST endpoint.
 *
 * The getId() value determines the URL path:
 *   /realms/{realm}/pqc-certs
 */
public class HybridCertsResourceProviderFactory implements RealmResourceProviderFactory {

    public static final String ID = "pqc-certs";

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new HybridCertsResourceProvider(session);
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }
}