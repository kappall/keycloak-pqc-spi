package me.karamellabadie.keycloak.pqc;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public class HybridCertsResourceProvider implements RealmResourceProvider {

    private final KeycloakSession session;

    public HybridCertsResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new HybridCertsResource(session);
    }

    @Override
    public void close() {
    }
}