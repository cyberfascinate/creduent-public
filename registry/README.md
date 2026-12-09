# Creduent Enterprise Node Registry (CREDUENT-005)

Open-source, headless (API-only) Creduent Node registry package licensed under **Apache 2.0**. Designed for private enterprise agent fleets that keep internal keys, attestations, and webhooks in self-hosted infrastructure while chaining cryptographic trust back to the Root Registry (`https://creduent.idevsec.com`) under [CREDUENT-005](../standards/CREDUENT-005-federation.md).

## Architecture & Security Controls

- **Headless API-Only Surface:** Exposes JSON API routes (`/register`, `/attest`, `/verify`, `/agents?capability=...`, `/ephemeral/verify`, `/attest/{agent_id}/vc`, `/attest/{agent_id}/facts`, `/statuslist/{list_id}`, `/renew`, `/revoke`, `/recovery/override`, `/attest/third-party`, `/attest/{agent_id}/endorsements`, `/challenge/{agent_id}`, `/verify-challenge`, `/webhook/*`, `/public-key`, `/health`, and `/.well-known/creduent-registry.json`) with no UI or Root-issuing authority.
- **SOC 2 Tamper-Evident Audit Log (`audit_log.py`):** Appends registration, direct attestation, renewal, revocation, recovery, and third-party endorsement events to `CREDUENT_AUDIT_LOG_PATH` using SHA-256 hash chaining (`prev_hash -> entry_hash`). Verify chain integrity anytime via `GET /audit-log/verify`.
- **Hardened Container:** Runs as non-root user `creduent` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `/health` healthcheck.
- **Admin Multisig & IBRL:** Supports Ed25519 multisig quorum (`CREDUENT_ADMIN_MULTISIG_KEYS`, `CREDUENT_ADMIN_QUORUM`) alongside `CREDUENT-ADMIN-KEY`, SSRF URL validation, and Identity-Based Rate Limiting (IBRL).

## Self-Hosting & Root-Attestation Setup

1. Generate an Ed25519 keypair for your Enterprise Node:
   ```bash
   python -c "from cryptography.hazmat.primitives.asymmetric import ed25519; from cryptography.hazmat.primitives import serialization; import base64; k=ed25519.Ed25519PrivateKey.generate(); print(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()); print('ed25519:' + base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode())"
   ```
2. Request a Root-signed `root_attestation` from `https://creduent.idevsec.com` (`POST /federation/attest-node`) using your Node's `registry_id`, `public_key`, `endpoint`, and `namespaces`.
3. Configure `.env`:
   ```bash
   cp .env.example .env
   # Populate CREDUENT_REGISTRY_KEY, CREDUENT_ROOT_ATTESTATION, and CREDUENT_ADMIN_KEY
   ```
4. Launch the container stack (or pull the prebuilt multi-arch image from GHCR / Docker Hub):
   ```bash
   docker compose up -d --build
   # Or pull prebuilt v2.8.0 image directly:
   docker pull ghcr.io/idevsec/creduent:2.8.0
   # Docker Hub mirror:
   docker pull idevsec/creduent:2.8.0
   ```
5. Verify federation metadata and health:
   ```bash
   curl -s http://127.0.0.1:8000/health
   curl -s http://127.0.0.1:8000/.well-known/creduent-registry.json
   ```

## Running Tests

```bash
python -m pytest -p no:xonsh -q
```

