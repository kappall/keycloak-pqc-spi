package me.karamellabadie.keycloak.pqc;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;

/**
 * Composite private key for id-MLDSA44-ECDSA-P256-SHA256 (RFC 10073, Section 4.2).
 *
 * Wraps BouncyCastle's JCA {@link CompositePrivateKey} (whose PKCS#8 OneAsymmetricKey
 * representation stores {@code mldsaSeed (32 bytes) || ECPrivateKey (RFC 5915)}, total 102 bytes).
 */
public class HybridPrivateKey implements PrivateKey {

    private final CompositePrivateKey compositePrivateKey;
    private final HybridPublicKey publicKey;


    public HybridPrivateKey(CompositePrivateKey compositePrivateKey, HybridPublicKey publicKey) {
        this.compositePrivateKey = compositePrivateKey;
        this.publicKey = publicKey;
    }

    /**
     * Generates a fresh composite key pair using BouncyCastle's JCA
     * {@code MLDSA44-ECDSA-P256-SHA256} generator and the FIPS-approved SP 800-90A DRBG
     * (satisfying RFC 10073 Section 9.3 prohibition on key reuse).
     */
    public static HybridPrivateKey generate() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
            HybridSignatureProvider.JCA_ALGORITHM, HybridSignatureProvider.BC_PROVIDER);
        kpg.initialize(null, HybridSignatureProvider.FIPS_RANDOM);
        KeyPair kp = kpg.generateKeyPair();
        return new HybridPrivateKey(
            (CompositePrivateKey) kp.getPrivate(),
            new HybridPublicKey((CompositePublicKey) kp.getPublic()));
    }

    @Override
    public String getAlgorithm() {
        return HybridSignatureProvider.ALGORITHM;
    }

    @Override
    public String getFormat() {
        return "PKCS#8-HYBRID";
    }

    public CompositePrivateKey getCompositePrivateKey() {
        return compositePrivateKey;
    }

    public HybridPublicKey getPublicKey() {
        return publicKey;
    }

    /** For ComponentModel storage. */
    public String toPkcs8Base64() {
        return Base64.getEncoder().encodeToString(compositePrivateKey.getEncoded());
    }

    @Override
    public byte[] getEncoded() {
        /*
        We could return the actual key material, but there's no reason to. getEncoded() is part of the java.security.Key interface,
        and some parts of Keycloak or its admin API might try to serialize or export keys by calling it. Returning empty bytes is a deliberate safety measure
        even if there's a bug or misconfiguration somewhere, private key material can never leak through this interface.
        */
        return new byte[0];
    }

    public static HybridPrivateKey fromPkcs8Base64(String pkcs8Base64) throws GeneralSecurityException {
        if (pkcs8Base64 == null || pkcs8Base64.isBlank()) {
            throw new GeneralSecurityException("Missing persisted composite PKCS#8 private key");
        }
        byte[] pkcs8Bytes = Base64.getDecoder().decode(pkcs8Base64);
        KeyFactory kf = KeyFactory.getInstance("COMPOSITE", HybridSignatureProvider.BC_PROVIDER);
        CompositePrivateKey priv = (CompositePrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));

        MLDSAPrivateKey mldsaPriv = (MLDSAPrivateKey) priv.getPrivateKeys().get(0);
        ECPrivateKey ecPriv = (ECPrivateKey) priv.getPrivateKeys().get(1);

        PublicKey mldsaPub = mldsaPriv.getPublicKey();
        ECNamedCurveParameterSpec curveSpec = ECNamedCurveTable.getParameterSpec("secp256r1");
        org.bouncycastle.math.ec.ECPoint q = curveSpec.getG().multiply(ecPriv.getS()).normalize();
        PublicKey ecPub = KeyFactory.getInstance("EC", HybridSignatureProvider.BC_PROVIDER)
            .generatePublic(new ECPublicKeySpec(q, curveSpec));

        CompositePublicKey compPub = new CompositePublicKey(
            new org.bouncycastle.asn1.ASN1ObjectIdentifier(HybridSignatureProvider.OID), mldsaPub, ecPub);
        return new HybridPrivateKey(priv, new HybridPublicKey(compPub));
    }
}