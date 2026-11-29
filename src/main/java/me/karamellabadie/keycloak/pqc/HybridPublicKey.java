package me.karamellabadie.keycloak.pqc;

import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.*;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;

/**
 * Composite public key for id-MLDSA44-ECDSA-P256-SHA256 (RFC 10073, Section 4.1).
 *
 * Wraps BouncyCastle's JCA {@link CompositePublicKey}, which natively encodes and decodes
 * the RFC 10073 SubjectPublicKeyInfo (OID 1.3.6.1.5.5.7.6.40) and exposes both component
 * JCA public keys ({@link MLDSAPublicKey} and {@link ECPublicKey}) per RFC 10073 Appendix C.
 */
public class HybridPublicKey implements PublicKey {

    public static final int MLDSA_PUBLIC_KEY_LENGTH = 1312;
    public static final int EC_COORDINATE_LENGTH = 32;
    public static final int EC_POINT_LENGTH = 1 + 2 * EC_COORDINATE_LENGTH;

    private static final ASN1ObjectIdentifier COMPOSITE_OID =
        new ASN1ObjectIdentifier(HybridSignatureProvider.OID);

    private final CompositePublicKey compositePublicKey;
    private final MLDSAPublicKey mldsaPublicKey;
    private final ECPublicKey ecPublicKey;

    public HybridPublicKey(CompositePublicKey compositePublicKey) {
        if (compositePublicKey == null || compositePublicKey.getPublicKeys().size() != 2) {
            throw new IllegalArgumentException("CompositePublicKey must contain ML-DSA-44 and ECDSA P-256 keys");
        }
        this.compositePublicKey = compositePublicKey;
        this.mldsaPublicKey = (MLDSAPublicKey) compositePublicKey.getPublicKeys().get(0);
        this.ecPublicKey = (ECPublicKey) compositePublicKey.getPublicKeys().get(1);
    }

    @Override
    public String getAlgorithm() {
        return HybridSignatureProvider.ALGORITHM;
    }

    @Override
    public String getFormat() {
        return "X.509";
    }

    public CompositePublicKey getCompositePublicKey() {
        return compositePublicKey;
    }

    public ECPublicKey getEcPublicKey() {
        return ecPublicKey;
    }

    public byte[] getMldsaPublicKeyBytes() {
        return mldsaPublicKey.getPublicData();
    }

    public byte[] getEcXCoordinate() {
        return toFixedUnsignedBytes(ecPublicKey.getW().getAffineX(), EC_COORDINATE_LENGTH);
    }

    /** Big-endian 32-byte Y coordinate of the P-256 public key. */
    public byte[] getEcYCoordinate() {
        return toFixedUnsignedBytes(ecPublicKey.getW().getAffineY(), EC_COORDINATE_LENGTH);
    }

    public static HybridPublicKey fromEncoded(byte[] spkiDer) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance("COMPOSITE", HybridSignatureProvider.BC_PROVIDER);
        PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spkiDer));
        return new HybridPublicKey((CompositePublicKey) pub);
    }

    public static HybridPublicKey fromRaw(byte[] rawBytes) throws GeneralSecurityException {
        if (rawBytes == null || rawBytes.length != MLDSA_PUBLIC_KEY_LENGTH + EC_POINT_LENGTH) {
            throw new GeneralSecurityException("Unexpected composite public key length");
        }
        try {
            SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(new AlgorithmIdentifier(COMPOSITE_OID), rawBytes);
            return fromEncoded(spki.getEncoded());
        } catch (Exception e) {
            throw new GeneralSecurityException("Invalid raw composite public key", e);
        }
    }

    @Override
    public byte[] getEncoded() {
        return  compositePublicKey.getEncoded();
    }

    public String toBase64() {
        return Base64.getEncoder().encodeToString(getEncoded());
    }

    private static byte[] toFixedUnsignedBytes(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        int start = raw.length > length ? raw.length - length : 0;
        int copyLen = raw.length - start;
        System.arraycopy(raw, start, out, length - copyLen, copyLen);
        return out;
    }
}