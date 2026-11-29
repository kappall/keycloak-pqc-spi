## Build & Packaging Instructions

This SPI implements composite ML-DSA-44 + ECDSA P-256 (`id-MLDSA44-ECDSA-P256-SHA256`, OID `1.3.6.1.5.5.7.6.40`) in accordance with **RFC 10073**, **RFC 9881** (ML-DSA seed private key format), and **RFC 9964** (`AKP` JWK representation). Java 21 or newer is supported (ML-DSA with FIPS 204 context parameter `ctx` is provided by Bouncy Castle):

```bash
mvn clean package
```

The output JAR `keycloak-pqc-spi-1.0.0.jar` is automatically placed into Keycloak's `/opt/keycloak/providers/` directory during Docker build.