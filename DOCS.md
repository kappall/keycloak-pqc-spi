# Keycloak Composite PQC SPI — Technical Documentation

Reference documentation for the `keycloak-pqc-spi` provider (`me.karamellabadie.keycloak.pqc`), covering its cryptographic design, Keycloak SPI integration, standards alignment, and deployment configuration.

---

## 1. Overview & Motivation

Standard Keycloak deployments sign tokens using classical algorithms (`RS256`, `ES256`, `EdDSA`), none of which resist attacks by a Cryptographically Relevant Quantum Computer (CRQC). Upstream Keycloak has no native post-quantum signature support as of v26 (tracked in [keycloak/keycloak#43690](https://github.com/keycloak/keycloak/issues/43690)).

This project implements a pluggable Keycloak SPI for **hybrid composite JWT signing** using **`HYBRID_P256_MLDSA44`**, mapped to the standardized IETF composite algorithm **`id-MLDSA44-ECDSA-P256-SHA256`** (OID `1.3.6.1.5.5.7.6.40`):

- **Classical component:** ECDSA over NIST P-256 (`secp256r1`) with SHA-256
- **Post-quantum component:** ML-DSA-44 (NIST FIPS 204, Security Category 2)

An attacker must break **both** algorithms independently to forge a token:
- If quantum computers break ECDSA P-256, ML-DSA-44 still protects token authenticity.
- If a mathematical weakness is discovered in ML-DSA-44, ECDSA P-256 still protects token authenticity.

ML-DSA-44 + ECDSA P-256 is chosen over larger ML-DSA parameter sets (ML-DSA-65/87) to keep Base64URL-encoded JWT bearer tokens practical for reverse proxies and API gateways (typically ~3.3 KB for the signature segment alone, fitting comfortably within common 8 KB HTTP header buffers).

### Standards Implemented
| Standard / Spec | Role in This SPI |
| :--- | :--- |
| **NIST FIPS 204** | ML-DSA-44 signature algorithm (`1312`-byte public key, `2420`-byte signature) and `ctx` parameter |
| **RFC 10073** | Composite signature format `id-MLDSA44-ECDSA-P256-SHA256` (OID `1.3.6.1.5.5.7.6.40`, domain separator `CompositeAlgorithmSignatures2025`) |
| **RFC 9881** | Compact ML-DSA private key seed encoding (`32`-byte seed + RFC 5915 EC private key = `102`-byte PKCS#8 `OneAsymmetricKey`) |
| **RFC 9964** | JWK representation for ML-DSA using `kty: "AKP"` (`alg: "ML-DSA-44"`, `pub`) |
| **RFC 7518** | Classical EC JWK representation (`kty: "EC"`, `crv: "P-256"`, `x`, `y`) |
| **NIST SP 800-90A** | Approved `Hash_DRBG(SHA-512)` with prediction resistance for key generation and signing |

---

## 2. How Keycloak's SPI Model Works

To add a custom asymmetric signing algorithm and publish its public keys, Keycloak requires three SPI extensions discovered via Java's `ServiceLoader` (`META-INF/services/`):

1. **`KeyProviderFactory` / `KeyProvider`** — Generates, persists, and exposes signing keys wrapped in Keycloak's `KeyWrapper`.
2. **`SignatureProviderFactory` / `SignatureProvider`** — Hooks into Keycloak's JWS/JWT pipeline to sign and verify payloads.
   - *Critical detail:* `SignatureProvider.isAsymmetricAlgorithm()` defaults to `false`. `HybridSignatureProvider` overrides it to return `true`; otherwise Keycloak routes the algorithm through its symmetric HMAC path and fails.
   - *KeyWrapper contract:* Keycloak manages keys as single `java.security.PrivateKey` and `java.security.PublicKey` objects inside `KeyWrapper`. `HybridPrivateKey` and `HybridPublicKey` wrap Bouncy Castle's `CompositePrivateKey` and `CompositePublicKey` so Keycloak treats the pair as a single logical key.
3. **`RealmResourceProviderFactory` / `RealmResourceProvider`** — Exposes a custom JAX-RS endpoint (`/realms/{realm}/pqc-certs`), because Keycloak's built-in `/protocol/openid-connect/certs` JWKS serializer does not natively support RFC 10073 composite or RFC 9964 `AKP` keys.

```mermaid
flowchart LR
    KC["Keycloak Token Builder"] --> SP["HybridSignatureProvider"]
    SP -->|"active key lookup"| KP["HybridKeyProvider"]
    KP -->|"PKCS#8 Base64"| CM[("Realm ComponentModel")]
    SP -->|"signs JWT"| SC["HybridSignatureSignerContext"]
    SC -->|"JCA Signature + Hash_DRBG"| BC["Bouncy Castle 1.85"]
    RP["Relying Party / Gateway"] -->|"GET /realms/{realm}/pqc-certs"| CR["HybridCertsResource"]
    CR -->|"reads HybridPublicKey"| KP
```

---

## 3. Build & Runtime Architecture (`pom.xml`)

Target toolchain (from `pom.xml`):
- **Java:** `21` (`maven.compiler.release` = `21`)
- **Keycloak:** `26.6.4`
- **Bouncy Castle:** `1.85` (`bcprov-jdk18on` + `bcpkix-jdk18on`)

| Dependency | Maven Scope | Purpose |
| :--- | :--- | :--- |
| `keycloak-server-spi` | `provided` | Core `KeyProvider`, `SignatureProvider`, `ComponentModel` APIs |
| `keycloak-server-spi-private` | `provided` | `KeyWrapper`, `KeyStatus`, `KeyUse`, `KeyUtils` |
| `keycloak-services` | `provided` | `KeycloakSession` and `RealmResourceProvider` |
| `jakarta.ws.rs-api` (`3.1.0`) | `provided` | JAX-RS `@GET`, `@Produces`, `Response` for `/pqc-certs` |
| `bcprov-jdk18on` / `bcpkix-jdk18on` (`1.85`) | `compile` (shaded) | Native JCA `MLDSA44-ECDSA-P256-SHA256`, `CompositePublicKey`, `CompositePrivateKey`, `SP800SecureRandomBuilder` |

`maven-shade-plugin` bundles Bouncy Castle classes directly into `target/keycloak-pqc-spi-1.0.0.jar` (excluding upstream `META-INF/*.SF|DSA|RSA` signatures) so the provider JAR is self-contained when dropped into Keycloak's `/opt/keycloak/providers/` directory.

> **Quarkus build note:** Keycloak 26 runs on Quarkus. After copying the JAR into `/opt/keycloak/providers/`, run `/opt/keycloak/bin/kc.sh build` before starting Keycloak so Quarkus indexes the new SPI classes.

---

## 4. Class-by-Class Walkthrough

All 11 classes live in `me.karamellabadie.keycloak.pqc`:

```mermaid
classDiagram
    HybridKeyProviderFactory --> HybridKeyProvider : creates
    HybridKeyProvider --> HybridPrivateKey : loads / generates
    HybridPrivateKey --> HybridPublicKey : derives
    HybridSignatureProviderFactory --> HybridSignatureProvider : creates
    HybridSignatureProvider --> HybridSignatureSignerContext : creates
    HybridSignatureProvider --> HybridSignatureVerifierContext : creates
    HybridSignatureSignerContext --> HybridPrivateKey : signs with
    HybridSignatureVerifierContext --> HybridPublicKey : verifies with
    HybridCertsResourceProviderFactory --> HybridCertsResourceProvider : creates
    HybridCertsResourceProvider --> HybridCertsResource : serves
    HybridCertsResource --> HybridPublicKey : serializes JWKs from
```

### 4.1 Key Management Subsystem

- **`HybridKeyProviderFactory`** (`ID = "hybrid-pqc-key-provider"`):
  - Appears in Keycloak Admin UI under Realm Settings → Keys → Providers.
  - Exposes configuration properties: `priority`, `enabled`, `active`, `kid` (Key ID), and `privateKey` (password-masked field).
  - On creation/validation, if `privateKey` is empty, it calls `HybridPrivateKey.generate()`, stores the Base64-encoded RFC 10073 PKCS#8 `OneAsymmetricKey` into `ComponentModel`, and persists it to the realm component store.

- **`HybridKeyProvider`**:
  - Loads the persisted `HybridPrivateKey` from `ComponentModel` via `HybridPrivateKey.fromPkcs8Base64(...)`, derives `HybridPublicKey`, and builds a `KeyWrapper` with:
    - `algorithm = "HYBRID_P256_MLDSA44"`
    - `type = "HYBRID"`
    - `use = KeyUse.SIG`
    - `kid` (configured value, or auto-derived via `KeyUtils.createKeyId(publicKey)`).

- **`HybridPrivateKey`** (`implements java.security.PrivateKey`):
  - Wraps Bouncy Castle's `CompositePrivateKey` (102-byte PKCS#8 `OneAsymmetricKey` storing the 32-byte ML-DSA seed concatenated with the RFC 5915 ECDSA P-256 private key).
  - `generate()` uses `KeyPairGenerator.getInstance("MLDSA44-ECDSA-P256-SHA256", BC_PROVIDER)` initialized with `HybridSignatureProvider.FIPS_RANDOM` (satisfying RFC 10073 §9.3 key-reuse prohibition).
  - `fromPkcs8Base64(...)` decodes the PKCS#8 key via `KeyFactory.getInstance("COMPOSITE", BC_PROVIDER)` and reconstructs both public components (`mldsaPriv.getPublicKey()` and `secp256r1` point multiplication `G * s`).
  - **Security guard:** `getEncoded()` intentionally returns `new byte[0]` so Keycloak internal serializers or Admin API endpoints cannot accidentally export raw private key material. Only `toPkcs8Base64()` exposes the key for `ComponentModel` persistence.

- **`HybridPublicKey`** (`implements java.security.PublicKey`):
  - Wraps Bouncy Castle's `CompositePublicKey` and validates it contains 2 keys (`MLDSAPublicKey` + `ECPublicKey`).
  - `getEncoded()` returns the standard X.509 `SubjectPublicKeyInfo` (SPKI) DER encoding under OID `1.3.6.1.5.5.7.6.40`.
  - Exposes `getMldsaPublicKeyBytes()` (`1312` bytes), `getEcXCoordinate()` (`32` bytes), and `getEcYCoordinate()` (`32` bytes) for JWK construction, plus `fromEncoded(byte[] spkiDer)` and `fromRaw(byte[] rawBytes)` (`1312 + 65 = 1377` bytes).

### 4.2 Signature Subsystem

- **`HybridSignatureProviderFactory`**:
  - Registers the algorithm ID `HYBRID_P256_MLDSA44` (used in JWT `"alg"` headers and realm configuration).

- **`HybridSignatureProvider`**:
  - Registers/retrieves `BouncyCastleProvider` (`BC_PROVIDER`) and constructs `FIPS_RANDOM`:
    ```java
    new SP800SecureRandomBuilder(new SecureRandom(), true)
        .buildHash(new SHA512Digest(), null, true);
    ```
  - Looks up the active `KeyUse.SIG` key for `HYBRID_P256_MLDSA44` and verifies `instanceof HybridPrivateKey` / `instanceof HybridPublicKey` to fail clearly on misconfiguration.
  - Overrides `isAsymmetricAlgorithm()` to return `true`.

- **`HybridSignatureSignerContext`**:
  - Signs JWT signing inputs (`header.payload`) via `Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", BC_PROVIDER)` initialized with `FIPS_RANDOM`.
  - Bouncy Castle handles the RFC 10073 domain separation prefix (`CompositeAlgorithmSignatures2025`), pre-hashing (`SHA-256`), FIPS 204 empty context (`ctx`), and composite encoding (`ML-DSA-44` `2420`-byte signature + DER-encoded ECDSA P-256 signature).

- **`HybridSignatureVerifierContext`**:
  - Rejects `null` signatures or signatures shorter than `2420` bytes immediately.
  - Verifies via `Signature.getInstance("MLDSA44-ECDSA-P256-SHA256", BC_PROVIDER)`, returning `false` on malformed ASN.1/cryptographic mismatch so invalid or stripped tokens are rejected.

### 4.3 Public Key Distribution Subsystem (`/pqc-certs`)

- **`HybridCertsResourceProviderFactory`** (`ID = "pqc-certs"`), **`HybridCertsResourceProvider`**, **`HybridCertsResource`**:
  - Maps `GET /realms/{realm}/pqc-certs` (`application/json`).
  - Streams all `KeyUse.SIG` keys matching `HYBRID_P256_MLDSA44` and returns both the composite X.509 SPKI and split JWKs for relying parties:

```json
{
  "keys": [
    {
      "kid": "<key-id>",
      "kty": "HYBRID",
      "alg": "HYBRID_P256_MLDSA44",
      "use": "sig",
      "oid": "1.3.6.1.5.5.7.6.40",
      "spki": "<base64url-encoded RFC 10073 SubjectPublicKeyInfo DER>",
      "ec": {
        "kty": "EC",
        "crv": "P-256",
        "x": "<base64url 32-byte X coordinate>",
        "y": "<base64url 32-byte Y coordinate>"
      },
      "mldsa": {
        "kty": "AKP",
        "alg": "ML-DSA-44",
        "pub": "<base64url 1312-byte ML-DSA-44 public key>"
      }
    }
  ]
}
```

---

## 5. ServiceLoader Registration (`META-INF/services`)

Four SPI service files under `src/main/resources/META-INF/services/` register the factories:

| Service File | Implementation Class |
| :--- | :--- |
| `org.keycloak.keys.KeyProviderFactory` | `me.karamellabadie.keycloak.pqc.HybridKeyProviderFactory` |
| `org.keycloak.crypto.KeyProviderFactory` | `me.karamellabadie.keycloak.pqc.HybridKeyProviderFactory` |
| `org.keycloak.crypto.SignatureProviderFactory` | `me.karamellabadie.keycloak.pqc.HybridSignatureProviderFactory` |
| `org.keycloak.services.resource.RealmResourceProviderFactory` | `me.karamellabadie.keycloak.pqc.HybridCertsResourceProviderFactory` |

`HybridKeyProviderFactory` is registered under both `org.keycloak.keys` and `org.keycloak.crypto` for compatibility across Keycloak 26's internal key-management modules.

---

## 6. Verification & Testing

Run the unit and Known-Answer Test (KAT) suite locally:

```bash
mvn clean test
```

`HybridSignatureTest` (`src/test/java/me/karamellabadie/keycloak/pqc/HybridSignatureTest.java`) verifies:
1. **Official RFC 10073 KAT vector** (`src/test/resources/rfc10073-mldsa44-ecdsa-p256-sha256.json`):
   - Raw public key parsing (`1312` B ML-DSA + `65` B EC point) and SPKI round-trip.
   - Private key PKCS#8 decoding and public-key derivation match the official test vector `pk`.
   - Official signature `s` verifies; `sWithContext` (non-empty FIPS 204 `ctx`) is rejected.
2. **End-to-end keygen, sign, and verify round-trip:**
   - Generates and persists key material via `HybridKeyProviderFactory` + `ComponentModel` and reloads it into a fresh provider instance.
   - Verifies valid composite signatures and confirms 1-bit corruption in either the ML-DSA portion or the ECDSA portion fails verification.

---

## 7. Keycloak Realm Configuration Reference

To activate `HYBRID_P256_MLDSA44` in a Keycloak realm (e.g., `pqc-realm`):

1. **Realm default algorithm:** Set `"defaultSignatureAlgorithm": "HYBRID_P256_MLDSA44"` (otherwise Keycloak defaults to `RS256`).
2. **Client token settings (optional per-client override):**
   ```json
   "access.token.signed.response.alg": "HYBRID_P256_MLDSA44",
   "id.token.signed.response.alg": "HYBRID_P256_MLDSA44",
   "userinfo.signed.response.alg": "HYBRID_P256_MLDSA44"
   ```
3. **KeyProvider component** (set `priority` above Keycloak's built-in `100` so the hybrid key is selected first):
   ```json
   "components": {
     "org.keycloak.keys.KeyProvider": [
       {
         "name": "hybrid-pqc-key-provider",
         "providerId": "hybrid-pqc-key-provider",
         "subComponents": {},
         "config": {
           "priority": ["1000"],
           "kid": ["hybrid-pqc-key-1"],
           "enabled": ["true"],
           "active": ["true"]
         }
       }
     ]
   }
   ```
4. **Relying party verification:** Relying parties fetch public keys from `/realms/{realm}/pqc-certs` and verify the JWT signature input (`ASCII(base64url(header) + "." + base64url(payload))`) using an RFC 10073 `id-MLDSA44-ECDSA-P256-SHA256` verifier (using `spki` directly in Bouncy Castle/OpenSSL-compatible stacks, or `ec` + `mldsa` components with RFC 10073 domain separation and pre-hashing).
