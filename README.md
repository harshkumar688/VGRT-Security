# Cloud Data Security Enhancement System Using V-GRT Methodology

A Spring Boot application implementing the **V-GRT** (**V**irtualization, **G**overnance, **R**isk Assessment, **T**rustworthy Security) methodology for encrypted personal file storage and multi-tenant organization workspaces.

## What is implemented

- **Tech Stack:** Java 21+, Spring Boot 4.1.2, Spring MVC, Spring Security, Spring Data JPA, Thymeleaf, Maven, H2 (local demo) / MySQL 8 (optional persistent storage).
- **Authentication & Personal Isolation:** Public account registration/login with BCrypt (cost 12) password hashing (12–72 character password requirement). Each account sees and downloads only its own files via owner-scoped database queries; unknown or foreign file IDs return `404` and record a `DENIED` audit event.
- **Hybrid Envelope Encryption:** Uploads up to 10 MB are encrypted on the backend with a fresh **AES-256-GCM** key and nonce. The symmetric file key is wrapped with **RSA-OAEP (SHA-256 / MGF1-SHA-256)**. Only ciphertext is written under the protected object directory; the database stores metadata, nonce, SHA-256 digest, and RSA-wrapped AES key.
- **Integrity Verification & Deletion:** SHA-256 digests are verified automatically on download and manually via `/files/{id}/verify` (and JSON API `POST /api/files/{id}/verify`). Users can permanently purge encrypted files from disk and database via `/files/{id}/delete`.
- **Organization / Community Workspaces (`/workspaces`):**
  - **Admin (Create Workspace):** Generates a unique **Workspace ID** (e.g., `WS-7K2M9Q`) and a random 10-character **Access Key / Password** (stored as a BCrypt hash). The credentials are displayed in a one-time confirmation banner after creation or key rotation.
  - **User (Join Workspace):** Users enter the **Workspace ID** and **Access Key** provided by the admin to unlock and join the workspace as a `MEMBER`.
  - **Role-Based Access Control (RBAC):** Supports `OWNER`, `ADMIN`, `MEMBER`, and `VIEWER` roles:
    - `VIEWER`: Read-only access (download and verify workspace files).
    - `MEMBER`: Upload, download, verify, and delete own uploaded files.
    - `ADMIN` / `OWNER`: Manage workspace members & roles, delete any workspace file, and rotate the workspace Access Key.
- **Live Risk Assessment (`/risk`):** Deterministic posture scoring recalculated from active audit telemetry (`POST /risk/reassess`).
- **Governance & Security Center (`/governance`, `/security`):** Account-level security status, control overview, and policy documentation.
- **Tamper-Evident Audit Ledger (`/admin/audit`):** Chronological security events (registration, login success/failure, file upload/download/verify/delete/denied, workspace create/join/role-update/member-add/remove/key-rotate) linked via a **SHA-256 hash chain** (`previousHash` → `recordHash`). Accessible only to users with the `ADMIN` role.
- **CSRF Protection:** Enabled for browser forms across the application.

## How It Works (Workflow)

1. **Register & Sign In:** Create an account at `/register` and sign in at `/login`. Passwords are hashed with BCrypt (cost 12).
2. **Personal Encrypted Vault (`/files` & `/upload`):**
   - Upload a file (≤ 10 MB) → backend encrypts bytes with a fresh AES-256-GCM key & nonce → wraps key with RSA-OAEP → writes ciphertext to `./data/objects/{uuid}.bin` → saves metadata + SHA-256 digest in DB → logs `FILE_UPLOAD` in the audit chain.
   - Download or verify → backend unwraps key, decrypts ciphertext, verifies SHA-256 digest & GCM auth tag → logs `FILE_DOWNLOAD` / `INTEGRITY_CHECK`.
3. **Organization Workspaces (`/workspaces`):**
   - Choose **Admin · Create Workspace** → enter name/description → receive unique **Workspace ID** (`WS-XXXXXX`) and **Access Key / Password**.
   - Share the ID and Key with employees/team members (or add them directly by username).
   - Employees choose **User · Join with ID & Key** → enter the credentials → gain access to shared encrypted workspace files according to their role.
   - Admins can rotate the Access Key anytime to revoke old credentials.
4. **Risk, Governance & Auditing:**
   - Visit `/dashboard`, `/security`, `/risk`, and `/governance` to inspect metrics and recalculate risk posture.
   - `ADMIN` users visit `/admin/audit` to review and verify the SHA-256 hash-chained audit ledger.

## Platform Pages & Routes

| Route | Description |
|---|---|
| `/` | Overview homepage (V-GRT architecture, interactive terminal preview, real feature links) |
| `/dashboard` | Security dashboard with user account status, file metrics, and activity summary |
| `/files` (`/vault`) | Personal encrypted file vault (list, download, verify integrity, delete) |
| `/upload` | Secure file upload form (AES-256-GCM + RSA-OAEP) |
| `/workspaces` | Organization workspaces — Admin create (ID + Access Key) or User join |
| `/workspaces/{id}` | Workspace detail — shared encrypted files, member & role management, key rotation |
| `/security` | Security center overview |
| `/risk` | Live risk posture assessment (`POST /risk/reassess`) |
| `/governance` | Governance and policies overview |
| `/admin/audit` | Tamper-evident SHA-256 hash-chained audit ledger (`ADMIN` role only) |
| `/about` | About the project |
| `/methodology` | V-GRT methodology overview |
| `/architecture` | System architecture overview |
| `/login` / `/register` | Authentication pages |

## Run Locally

- **Prerequisites:** JDK 21+ (or JDK 23/25). Network access is needed the first time Maven Wrapper downloads dependencies.
- On Windows PowerShell, run:
  ```powershell
  .\run-local.ps1
  ```
  *(Or run `run-local.cmd`.)* It builds the project, generates an ephemeral RSA key pair for the session, and starts Spring Boot at **`http://localhost:8081`**.
- The default database is in-memory H2, so accounts, workspaces, audit records, and file metadata are cleared when the app stops.

## MySQL Setup (Optional)

For persistent MySQL 8 storage, create a database and least-privilege user, then configure environment variables before starting:

```sql
CREATE DATABASE vgrt_securecloud CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER 'vgrt_app'@'localhost' IDENTIFIED BY 'replace-with-a-long-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES ON vgrt_securecloud.* TO 'vgrt_app'@'localhost';
```

Set a persistent RSA key pair (`VGRT_RSA_PUBLIC_KEY` and `VGRT_RSA_PRIVATE_KEY`) generated via:

```powershell
.\mvnw.cmd -DskipTests package
java -jar .\target\secure-cloud-0.1.0.jar --generate-crypto-keys
```

> Keep the private key secret and backed up securely — losing it makes previously stored encrypted files undecryptable.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DB_URL` | in-memory H2 (local) | MySQL JDBC URL |
| `DB_USERNAME` | `vgrt_app` | MySQL application user |
| `DB_PASSWORD` | `change-me` | MySQL application password |
| `VGRT_STORAGE_ROOT` | `./data/objects` | Directory containing encrypted object bytes |
| `VGRT_RSA_PUBLIC_KEY` | unset | Base64-encoded X.509 RSA public key |
| `VGRT_RSA_PRIVATE_KEY` | unset | Base64-encoded PKCS#8 RSA private key |
| `PORT` | `8081` (`run-local.ps1`) / `8080` | HTTP port |

## Security Scope & Limitations

This is an educational, single-process prototype. Local demos use in-memory H2 storage and ephemeral RSA keys passed via environment variables (not a hardware security module or external KMS). Features not currently implemented include rate limiting / account lockout, email verification, password reset, data classification labels, retention/auto-expiry rules, and remote cloud object storage adapters. Serve behind HTTPS for any network deployment.
auther licence are reserved
