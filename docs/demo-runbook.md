# PP-DID-ZKP local B5 demo runbook

This runbook exercises the development B5 flow with synthetic issuer records. It binds services to loopback and does not represent a production deployment or a B7 non-revocation claim.

## 1. Create a fresh demo workspace

Run from the repository root. Each issuer bootstrap is one-time, so use a new temporary directory for every run.

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"
if [ -e "$DEMO_ROOT" ]; then
  printf 'Remove or rename the existing demo directory first: %s\n' "$DEMO_ROOT"
  exit 1
fi

DEMO_NOW="$(date -u +%s)"
DEMO_DEFINITION_UNTIL="$((DEMO_NOW + 31536000))"

mkdir -p "$DEMO_ROOT"

cat > "$DEMO_ROOT/university-subjects.json" <<'JSON'
[
  {
    "local_subject_ref": "demo-holder-001",
    "demo_auth_code": "university-demo-code",
    "degree_name": "Bachelor of Technology",
    "field_of_study": "Computer Science",
    "isced_level": 6,
    "graduation_day": 19000,
    "valid_from_day": 18000,
    "valid_until_day": 30000
  }
]
JSON

cat > "$DEMO_ROOT/employer-subjects.json" <<'JSON'
[
  {
    "local_subject_ref": "demo-holder-001",
    "demo_auth_code": "employer-demo-code",
    "annual_income_inr": 1200000,
    "employment_start_day": 18000,
    "valid_from_day": 18000,
    "valid_until_day": 30000
  }
]
JSON
```

The records are synthetic. The holder supplies only the local subject reference, demo authentication code, and hidden holder-link secret; the issuer supplies the authoritative credential claims.

## 2. Bootstrap the services

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"
DEMO_NOW="$(date -u +%s)"
DEMO_DEFINITION_UNTIL="$((DEMO_NOW + 31536000))"

cargo run -p university-issuer -- bootstrap \
  --state-dir "$DEMO_ROOT/university-state" \
  --master-secret-file "$DEMO_ROOT/university-master.key" \
  --did did:web:university.example \
  --valid-from "$DEMO_NOW" \
  --valid-until "$DEMO_DEFINITION_UNTIL"

cargo run -p employer-issuer -- bootstrap \
  --state-dir "$DEMO_ROOT/employer-state" \
  --master-secret-file "$DEMO_ROOT/employer-master.key" \
  --did did:web:employer.example \
  --valid-from "$DEMO_NOW" \
  --valid-until "$DEMO_DEFINITION_UNTIL"

cargo run -p verifier-service -- bootstrap \
  --state-dir "$DEMO_ROOT/verifier-state" \
  --master-secret-file "$DEMO_ROOT/verifier-master.key" \
  --did did:web:verifier.example \
  --audience http://127.0.0.1:8200 \
  --education-did-file "$DEMO_ROOT/university-state/did.json" \
  --education-definition-file "$DEMO_ROOT/university-state/issuer-definition.json" \
  --employment-did-file "$DEMO_ROOT/employer-state/did.json" \
  --employment-definition-file "$DEMO_ROOT/employer-state/issuer-definition.json"
```

## 3. Start the backend services

Run each command in its own terminal from the repository root.

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"

cargo run -p university-issuer -- serve \
  --state-dir "$DEMO_ROOT/university-state" \
  --master-secret-file "$DEMO_ROOT/university-master.key" \
  --subjects-file "$DEMO_ROOT/university-subjects.json" \
  --listen 127.0.0.1:8101
```

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"

cargo run -p employer-issuer -- serve \
  --state-dir "$DEMO_ROOT/employer-state" \
  --master-secret-file "$DEMO_ROOT/employer-master.key" \
  --subjects-file "$DEMO_ROOT/employer-subjects.json" \
  --listen 127.0.0.1:8102
```

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"

cargo run -p verifier-service -- serve \
  --state-dir "$DEMO_ROOT/verifier-state" \
  --master-secret-file "$DEMO_ROOT/verifier-master.key" \
  --listen 127.0.0.1:8200
```

Confirm all three `/health` endpoints return HTTP 200 before launching the UIs.

## 4. Start the UIs

In a fourth terminal, start the demo verifier and issuer monitor. Its Vite development proxy maps `/api/university`, `/api/employer`, and `/api/verifier` to the local services.

```sh
cd apps/demo-web
npm run dev
```

In a fifth terminal, start the Tauri holder wallet.

```sh
cd apps/holder-wallet
npm run tauri dev
```

In the wallet Settings page, use these service URLs:

```text
University issuer: http://127.0.0.1:8101
Employer issuer:   http://127.0.0.1:8102
Verifier:          http://127.0.0.1:8200
```

## 5. Perform the B5 user flow

1. Create a wallet and unlock it with a demo password.
2. Issue and store the university credential using subject `demo-holder-001` and code `university-demo-code`.
3. Issue and store the employer credential using subject `demo-holder-001` and code `employer-demo-code`.
4. In the demo-web verifier portal, create a verification request and copy its request ID.
5. In the wallet Verify page, enter the request ID and inspect the authenticated request.
6. Review the verifier, audience, income threshold, education range, validity date, and accepted issuer definitions shown on the consent screen.
7. Approve once. The wallet creates the proof in Rust and submits it to the verifier.
8. Refresh the verifier portal and inspect the structured result. The presentation should not disclose the holder-link secret, credential claims, or raw credentials.
9. Confirm the request is consumed and a replay is rejected. The complete proof-flow and replay regression is also covered by `cargo test -p verifier-core --test full_two_issuer_privacy_flow --locked`.

The standard B5 route reports revocation as `NOT_CHECKED`. The issuer's signed `/v1/revocation-state` endpoint is an M9 building block. The optional verifier-core B7 method now authenticates supplied states, enforces a 24-hour prototype freshness limit, and persists a per-definition anti-rollback high-water mark. The state is still supplied out of band: verifier-side retrieval/trusted-cache selection, versioned signed consent semantics, and holder witness refresh are not yet part of the public application flow. Do not use this runbook to claim B7 verification.

## 6. Run automated negative and regression cases

From the repository root:

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The adversarial suites cover mutated requests, wrong issuer material, expired credentials, malformed presentations, duplicate submissions, and replay. They provide the deterministic negative cases without exporting a real wallet presentation from the UI.

## Cleanup

Stop the five local processes with Ctrl-C. After confirming `DEMO_ROOT` points to the temporary directory created in section 1, remove it:

```sh
DEMO_ROOT="/tmp/ppdidzkp-demo-local"
rm -rf "$DEMO_ROOT"
```

The Vite proxy is configured for development and preview. A production deployment needs an equivalent reverse proxy and hardened HTTPS/origin policy before the browser UI can reach these services.
