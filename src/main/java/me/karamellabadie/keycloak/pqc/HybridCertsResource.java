package me.karamellabadie.keycloak.pqc;

import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.KeycloakSession;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Jakarta resource serving hybrid PQC public keys at /realms/{realm}/pqc-certs.
 *
 * Returns both EC and PQC public key components so external services
 *  can fetch them and perform cryptographic signature verification. Uses RFC 7518 for EC and RFC 9964 for ML-DSA.
 */
@Provider
public class HybridCertsResource {

    private final KeycloakSession session;

    public HybridCertsResource(KeycloakSession session) {
        this.session = session;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    public Response getHybridPublicKeys() {
        List<KeyWrapper> hybridKeys = session.keys()
            .getKeysStream(session.getContext().getRealm(), KeyUse.SIG, HybridSignatureProvider.ALGORITHM)
            .collect(Collectors.toList());

        List<Map<String, Object>> keysList = new ArrayList<>();

        for (KeyWrapper kw : hybridKeys) {
            if (!(kw.getPublicKey() instanceof HybridPublicKey hpk)) {
                continue;
            }
            Map<String, Object> ecJwk = new LinkedHashMap<>();
            ecJwk.put("kty", "EC");
            ecJwk.put("crv", "P-256");
            ecJwk.put("x", base64Url(hpk.getEcXCoordinate()));
            ecJwk.put("y", base64Url(hpk.getEcYCoordinate()));

            Map<String, Object> mldsaJwk = new LinkedHashMap<>();
            mldsaJwk.put("kty", "AKP");
            mldsaJwk.put("alg", "ML-DSA-44");
            mldsaJwk.put("pub", base64Url(hpk.getMldsaPublicKeyBytes()));

            Map<String, Object> keyMap = new LinkedHashMap<>();
            keyMap.put("kid", kw.getKid());
            keyMap.put("kty", "HYBRID");
            keyMap.put("alg", kw.getAlgorithm());
            keyMap.put("use", "sig");
            keyMap.put("oid", HybridSignatureProvider.OID);
            keyMap.put("spki", base64Url(hpk.getEncoded()));
            keyMap.put("ec", ecJwk);
            keyMap.put("mldsa", mldsaJwk);

            keysList.add(keyMap);
        }

        Map<String, Object> responseMap = new LinkedHashMap<>();
        responseMap.put("keys", keysList);

        return Response.ok(responseMap).build();
    }

    private static String base64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}