package me.karamellabadie.keycloak.pqc;

import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.KeyProvider;

import me.karamellabadie.keycloak.pqc.HybridKeyProviderFactory;
import me.karamellabadie.keycloak.pqc.HybridPrivateKey;
import me.karamellabadie.keycloak.pqc.HybridPublicKey;
import me.karamellabadie.keycloak.pqc.HybridSignatureSignerContext;
import me.karamellabadie.keycloak.pqc.HybridSignatureVerifierContext;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

public class HybridSignatureTest {

    @Test
    void verifyRfc10073OfficialTestVector() throws Exception {
        try (InputStream in = getClass().getResourceAsStream("/rfc10073-mldsa44-ecdsa-p256-sha256.json")) {
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);

            byte[] m = Base64.getDecoder().decode(extractField(json, "m"));
            byte[] pkRaw = Base64.getDecoder().decode(extractField(json, "pk"));
            String skPkcs8B64 = extractField(json, "sk_pkcs8");
            byte[] sig = Base64.getDecoder().decode(extractField(json, "s"));
            byte[] sigWithCtx = Base64.getDecoder().decode(extractField(json, "sWithContext"));

            HybridPublicKey hpk = HybridPublicKey.fromRaw(pkRaw);
            assertEquals(HybridPublicKey.MLDSA_PUBLIC_KEY_LENGTH, hpk.getMldsaPublicKeyBytes().length);
            assertEquals(HybridPublicKey.EC_COORDINATE_LENGTH, hpk.getEcXCoordinate().length);
            assertEquals(HybridPublicKey.EC_COORDINATE_LENGTH, hpk.getEcYCoordinate().length);

            HybridPublicKey hpkDecoded = HybridPublicKey.fromEncoded(hpk.getEncoded());
            assertArrayEquals(hpk.getEncoded(), hpkDecoded.getEncoded());

            HybridPrivateKey hsk = HybridPrivateKey.fromPkcs8Base64(skPkcs8B64);
            assertArrayEquals(hpk.getEncoded(), hsk.getPublicKey().getEncoded(),
                "Public key derived from RFC 10073 sk_pkcs8 must equal official pk");

            KeyWrapper kw = new KeyWrapper();
            kw.setKid("rfc10073-kat");
            kw.setPrivateKey(hsk);
            kw.setPublicKey(hpkDecoded);
            HybridSignatureVerifierContext verifier = new HybridSignatureVerifierContext(kw);

            assertTrue(verifier.verify(m, sig),
                "RFC 10073 official test vector signature must verify");

            assertFalse(verifier.verify(m, sigWithCtx),
                "Signature with non-empty context must be rejected when expecting empty context");

            HybridSignatureSignerContext signer = new HybridSignatureSignerContext(kw);
            assertTrue(verifier.verify(m, signer.sign(m)));
        }
    }

    @Test
    void keyGenerationSignAndVerifyRoundTrip() throws Exception {
        HybridKeyProviderFactory factory = new HybridKeyProviderFactory();
        ComponentModel model = new ComponentModel();
        model.setId("test-component-id");
        model.put(HybridKeyProviderFactory.KID, "test-kid-1");

        KeyProvider provider1 = factory.create(null, model);
        assertNotNull(model.get(HybridKeyProviderFactory.PRIVATE_KEY));

        KeyWrapper kw1 = provider1.getKeysStream().findFirst().orElseThrow();
        assertEquals("test-kid-1", kw1.getKid());

        KeyProvider provider2 = factory.create(null, model);
        KeyWrapper kw2 = provider2.getKeysStream().findFirst().orElseThrow();
        assertArrayEquals(kw1.getPublicKey().getEncoded(), kw2.getPublicKey().getEncoded());

        HybridSignatureSignerContext signer = new HybridSignatureSignerContext(kw1);
        HybridSignatureVerifierContext verifier = new HybridSignatureVerifierContext(kw2);

        byte[] payload = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkby1ub3QtbG9vay1hdC1tZS1sb2wifQ".getBytes(StandardCharsets.US_ASCII);
        byte[] signature = signer.sign(payload);
        assertTrue(signature.length > HybridSignatureSignerContext.MLDSA_SIGNATURE_LENGTH);
        assertTrue(verifier.verify(payload, signature));

        // Corrupt ML-DSA component -> must fail
        byte[] badMldsa = signature.clone();
        badMldsa[10] ^= 0x01;
        assertFalse(verifier.verify(payload, badMldsa));

        // Corrupt ECDSA component -> must fail
        byte[] badEcdsa = signature.clone();
        badEcdsa[badEcdsa.length - 2] ^= 0x01;
        assertFalse(verifier.verify(payload, badEcdsa));
    }

    private static String extractField(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]+)\"").matcher(json);
        assertTrue(m.find(), "Missing field " + name);
        return m.group(1);
    }
}