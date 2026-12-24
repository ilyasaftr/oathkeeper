## Cryptography: CNSA-2.0-aligned, future-first standard fallback (2026-12-23)

Klawu is CNSA-2.0-aligned, never "CNSA 2.0 compliant". Full guidelines:
klawu-ory `docs/cnsa-2.0-aligned.md`. Core rule: always offer/prefer the highest
CNSA 2.0 algorithm first (ML-DSA-87, ML-KEM-1024, SHA-512) so Klawu already
supports the future when platforms catch up; keep global-standard fallback
(ES256/RS256, X25519MLKEM768, SHA-256 protocol hashes) where real users or third
parties control their side; where only one choice is possible and Klawu controls
both ends, always choose ML-DSA-87 / the CNSA algorithm with no fallback. Never
a middle option (ML-DSA-44/65, ML-KEM-768) as future target where Klawu controls
both ends; user-controlled authenticators use the descending passkey ladder
below (Ilyasa, 2026-12-24). ML-DSA is signatures only, never
encryption/hash/MAC.

- Signatures: ML-DSA-87 pure preferred. Klawu both-ends surfaces (ID tokens,
  DPoP, internal JWT/mTLS, Talos, audit/invoice, CLI device): ML-DSA-87 only.
  User/third-party surfaces: 87 first, standard fallback (passkey ladder
  ML-DSA-87 -> ML-DSA-65 -> ML-DSA-44 -> ES512 -> ES384 -> EdDSA -> ES256 ->
  RS256, COSE [-50, -49, -48, -36, -35, -8, -7, -257], algorithm recorded per
  credential, refresh stronger-only and never ES256 in refresh; social RS256
  AAL1 + step-up, no Apple; Web Bot Auth ML-DSA-87 preferred, Ed25519 standard
  fallback only; ML-DSA-44/65 acceptance removed there (middle tier on a
  Klawu-controlled verification surface)).
- Key establishment: ML-KEM-1024 preferred internal (SecP384r1MLKEM1024
  transitional); public edge X25519MLKEM768 hybrid fallback.
- Encryption/AEAD: AES-256-GCM. Hash/HMAC/KDF: SHA-512 default, SHA-384 where
  standard fixes it; SHA-256 only named protocol fallback. MAC HMAC-SHA-512
  64-byte keys. Passwords PBKDF2-HMAC-SHA-512. TOTP HMAC-SHA-512.
- OAuth/DPoP hashes: draft S512 / jkt#S512 / ath#S512 preferred, internal-only
  clients; standard S256 fallback only if a real external client ever exists.
- Named exceptions: public edge TLS, WebAuthn rpIdHash, social IdPs, Restate
  Ed25519 pending upstream, Tailscale/OpenSSH/DNSSEC, historical ML-DSA-44
  evidence verification, Go TLS 1.3 suite limits. Escalate instead of inventing
  exceptions.
- Dev phase: breaking changes on Klawu surfaces, no compat shims; dual-alg only
  as future-first standard fallback. Every crypto PR states suite line,
  fallback/exception touched, banned-token grep evidence for Klawu-controlled
  surfaces; discovery must match enforcement and preference order; check
  ML-DSA-87 header budgets (~6.6 KB JWS, ~10.1 KB DPoP proof).
