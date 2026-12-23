
## Cryptography: CNSA-2.0-aligned profile (2026-12-23)

Klawu is CNSA-2.0-aligned, never "CNSA 2.0 compliant" (compliance requires FIPS 140-3 validated modules, NIAP validation, and an authorizing official). Full guidelines: klawu-ory `docs/cnsa-2.0-aligned.md`. ML-DSA is signatures only, never encryption/hash/MAC; maximalist means every primitive is the CNSA algorithm for its job.

- Signatures: ML-DSA-87 pure only. Banned: ML-DSA-44/65 signing, ECDSA, RSA, Ed25519, HashML-DSA.
- Key establishment (internal): ML-KEM-1024 (SecP384r1MLKEM1024 transitional where pure unavailable). Banned internal X25519MLKEM768/X25519/ECDH.
- Encryption/AEAD: AES-256-GCM only. Banned ChaCha/XChaCha/secretbox/AES-128.
- Hash/HMAC/HKDF/KDF: SHA-512 default, SHA-384 where a standard fixes it. Banned SHA-256/SHA-512/256 outside named protocol exceptions.
- MAC: HMAC-SHA-512, 64-byte keys, full tags. Passwords: PBKDF2-HMAC-SHA-512. TOTP: HMAC-SHA-512 only.
- Passkeys: ML-DSA-87 (COSE -50) only; native authenticators wait. OAuth/DPoP hashes: draft S512 / jkt#S512 / ath#S512, internal-only clients.
- Named exceptions only: public edge TLS, WebAuthn rpIdHash, social IdP RS256 (AAL1 + step-up, no Apple), Restate Ed25519 pending upstream, Tailscale/OpenSSH/DNSSEC upstream limits, historical ML-DSA-44 evidence verification, Go TLS 1.3 suite limits. Anything else is a bug; escalate instead of inventing exceptions.
- Dev phase: breaking changes, no dual-algorithm windows or compat shims. Every crypto PR states suite line, exception touched, and banned-token grep evidence (`ML-DSA-44`, `sha256`, `xchacha`, `secretbox`, `bcrypt`, `argon2`, `Ed25519`, `ES256`, `RS256`, `md5`); discovery/metadata must match enforcement; check ML-DSA-87 header size budgets (~6.6 KB JWS, ~10.1 KB DPoP proof).
