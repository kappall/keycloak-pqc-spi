# Keycloak Composite PQC SPI (`HYBRID_P256_MLDSA44`)

Pluggable Keycloak 26 SPI for hybrid post-quantum composite JWT signing using **ML-DSA-44 + ECDSA P-256** (`id-MLDSA44-ECDSA-P256-SHA256`, OID `1.3.6.1.5.5.7.6.40`), aligned with **RFC 10073**, **RFC 9881** (ML-DSA seed private key format), and **RFC 9964** (`AKP` JWK representation).

> **Note on Project Origin & Scope:** This SPI was originally developed as a Proof of Concept (PoC) within a larger private project and extracted into this standalone repository for public reference. Because it was separated from the parent repository, the original commit history was not transferred. It is published as a PoC for evaluation and prototyping rather than a production-audited release.

## Prerequisites

- **Java 21+** (`maven.compiler.release=21`)
- **Maven**
- **Keycloak 26.x** (built and tested against `26.6.4`; Bouncy Castle `1.85` is shaded into the output JAR)

## Test & Build

Run the unit and official RFC 10073 Known-Answer Test (KAT) suite:

```bash
mvn clean test
```

Package the self-contained shaded provider JAR:

```bash
mvn clean package
```

## Deploying to Keycloak 26

1. Copy `target/keycloak-pqc-spi-1.0.0.jar` into Keycloak's `/opt/keycloak/providers/` directory.
2. Run `/opt/keycloak/bin/kc.sh build` so Quarkus indexes the new SPI classes before starting Keycloak.
3. Configure your realm to use `HYBRID_P256_MLDSA44` and add the `hybrid-pqc-key-provider` key provider component.

For the full architecture, class-by-class walkthrough, `/realms/{realm}/pqc-certs` response schema, and realm configuration JSON, see [DOCS.md](DOCS.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
