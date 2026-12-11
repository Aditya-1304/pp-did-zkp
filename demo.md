I re-audited the **current `main`**, not the previous version. The head is:

```
095419dc11c950d59f0ce217d74b5c6944a3ebd0
integration of fe and be
```

The most important result is that the latest GitHub CI is **fully green**. On this exact commit, GitHub successfully ran `cargo fmt`, the entire Rust workspace test suite, clippy with `-D warnings`, the holder-wallet frontend build, demo-web tests, and demo-web build.

### B7 will not interfere with tomorrow's demo

I traced the runtime path carefully. Your browser/Tauri demo is still B5:

```
demo-web
    ↓
POST /v1/verification-requests
    ↓
VerificationRequestV1
    ↓
holder wallet authenticates request
    ↓
B5 compound ZKP
    ↓
POST /v1/presentations
    ↓
VerifierCore::verify_presentation()
    ↓
verify_presentation_internal(..., None)
    ↓
RevocationStatus::NOT_CHECKED
```

The accidental B7 additions exist in the Rust code, but the normal HTTP verifier route **does not call them**. The separate `verify_presentation_b7()` and B7 request/storage structures are not wired into the live browser demo. `verify_presentation_with_revocation()` also remains a Rust method, but nothing in the frontend HTTP flow calls it.

The issuer now exposes `/v1/revocation-state`, but the browser and Tauri B5 flow do not consume it. So **leave the B7 code alone tonight**. Changing or deleting it immediately before a review would create more risk than leaving tested code in place.

One thing to be precise about if a professor notices it: say that **B7 is an experimental/optional non-revocation extension currently present at the backend level, while tomorrow's complete application demonstration uses the frozen B5 path and therefore reports revocation as `NOT_CHECKED`.**

---

# What I want you to do tonight

First make sure your local tree is exactly this green commit.

From the repository root:

```
git checkout main
git pull --ff-only

git rev-parse HEAD
```

You want:

```
095419dc11c950d59f0ce217d74b5c6944a3ebd0
```

Then do one full local validation:

```
cargo fmt --all -- --check

cargo test --workspace --locked

cargo clippy \
  --workspace \
  --all-targets \
  --locked \
  -- \
  -D warnings
```

Then demo-web:

```
cd apps/demo-web

npm ci
npm test
npm run build

cd ../..
```

Then holder:

```
cd apps/holder-wallet

npm ci
npm run build

cd ../..
```

Finally precompile the Rust workspace so tomorrow you don't spend the review waiting for Rust compilation:

```
cargo build --workspace --locked
```

I would also launch this once tonight:

```
cd apps/holder-wallet
npm run tauri dev
```

Once the window opens successfully, close it with `Ctrl+C`. This warms most of the Tauri/Rust build cache.

---

# Tomorrow: clean demo initialization

I recommend **not using the normal persistent holder wallet** for the presentation. We can isolate tomorrow's wallet by setting `XDG_DATA_HOME` only for the Tauri process. Your Tauri code stores `wallet.db` under `app_data_dir()`, and on Linux Tauri's data directory follows $XDG_DATA_HOME when it is set. [Tauri](https://v2.tauri.app/ja/reference/javascript/api/namespacepath/?utm_source=chatgpt.com)

This gives you a totally clean demo without deleting your existing wallet.

From the **repository root**, run this once before the review:

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

rm -rf "$DEMO_ROOT"
mkdir -p "$DEMO_ROOT"

DEMO_NOW="$(date -u +%s)"
DEMO_DEFINITION_UNTIL="$((DEMO_NOW + 31536000))"
```

Now create the University synthetic record:

```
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
```

Employer synthetic record:

```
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

These values are currently valid for the demo. Income is ₹12 lakh, while the verifier threshold is ₹8 lakh. Education is ISCED 6, inside your accepted 6–8 range.

---

# Bootstrap University

Still from repository root:

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

DEMO_NOW="$(date -u +%s)"
DEMO_DEFINITION_UNTIL="$((DEMO_NOW + 31536000))"

cargo run --locked -p university-issuer -- bootstrap \
  --state-dir "$DEMO_ROOT/university-state" \
  --master-secret-file "$DEMO_ROOT/university-master.key" \
  --did did:web:university.example \
  --valid-from "$DEMO_NOW" \
  --valid-until "$DEMO_DEFINITION_UNTIL"
```

It should print a JSON bootstrap summary.

---

# Bootstrap Employer

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

DEMO_NOW="$(date -u +%s)"
DEMO_DEFINITION_UNTIL="$((DEMO_NOW + 31536000))"

cargo run --locked -p employer-issuer -- bootstrap \
  --state-dir "$DEMO_ROOT/employer-state" \
  --master-secret-file "$DEMO_ROOT/employer-master.key" \
  --did did:web:employer.example \
  --valid-from "$DEMO_NOW" \
  --valid-until "$DEMO_DEFINITION_UNTIL"
```

---

# Bootstrap Verifier

Do this **after both issuers** because the verifier imports their DID documents and signed credential definitions:

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

cargo run --locked -p verifier-service -- bootstrap \
  --state-dir "$DEMO_ROOT/verifier-state" \
  --master-secret-file "$DEMO_ROOT/verifier-master.key" \
  --did did:web:verifier.example \
  --audience http://127.0.0.1:8200 \
  --education-did-file "$DEMO_ROOT/university-state/did.json" \
  --education-definition-file "$DEMO_ROOT/university-state/issuer-definition.json" \
  --employment-did-file "$DEMO_ROOT/employer-state/did.json" \
  --employment-definition-file "$DEMO_ROOT/employer-state/issuer-definition.json"
```

At this point all cryptographic identities are frozen for this particular demo run.

---

# Terminal 1: University backend

Leave this running:

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

cargo run --locked -p university-issuer -- serve \
  --state-dir "$DEMO_ROOT/university-state" \
  --master-secret-file "$DEMO_ROOT/university-master.key" \
  --subjects-file "$DEMO_ROOT/university-subjects.json" \
  --listen 127.0.0.1:8101
```

Expected port:

```
8101
```

---

# Terminal 2: Employer backend

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

cargo run --locked -p employer-issuer -- serve \
  --state-dir "$DEMO_ROOT/employer-state" \
  --master-secret-file "$DEMO_ROOT/employer-master.key" \
  --subjects-file "$DEMO_ROOT/employer-subjects.json" \
  --listen 127.0.0.1:8102
```

Expected port:

```
8102
```

---

# Terminal 3: Verifier backend

```
export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"

cargo run --locked -p verifier-service -- serve \
  --state-dir "$DEMO_ROOT/verifier-state" \
  --master-secret-file "$DEMO_ROOT/verifier-master.key" \
  --listen 127.0.0.1:8200
```

Expected port:

```
8200
```

---

# Before opening the UI: backend sanity check

Use another terminal:

```
curl -fsS http://127.0.0.1:8101/health
echo

curl -fsS http://127.0.0.1:8102/health
echo

curl -fsS http://127.0.0.1:8200/health
echo
```

All three must return successfully.

You can also demonstrate the public issuer material if needed:

```
curl -fsS http://127.0.0.1:8101/.well-known/did.json
echo
```

```
curl -fsS http://127.0.0.1:8101/v1/credential-definition
echo
```

and Employer:

```
curl -fsS http://127.0.0.1:8102/.well-known/did.json
echo
```

```
curl -fsS http://127.0.0.1:8102/v1/credential-definition
echo
```

For the actual presentation, though, use the UI instead of spending time showing raw JSON.

---

# Terminal 4: Demo website

```
cd apps/demo-web

npm run dev
```

It should be available at:

```
http://127.0.0.1:5173
```

The Vite proxy is correctly configured:

```
/api/university → 127.0.0.1:8101
/api/employer   → 127.0.0.1:8102
/api/verifier   → 127.0.0.1:8200
```

Open:

```
http://127.0.0.1:5173
```

Check **System** first. That gives you a nice visual confirmation that all services are alive.

---

# Terminal 5: Holder Wallet

This is the important command.

```
cd apps/holder-wallet

export DEMO_ROOT="$HOME/.ppdidzkp-review-demo"
export XDG_DATA_HOME="$DEMO_ROOT/xdg-data"

npm run tauri dev
```

Because this Tauri process uses a separate $XDG_DATA_HOME, it gets a fresh isolated `app_data_dir` and therefore a fresh `wallet.db`, instead of modifying your normal wallet state. Tauri documents `appDataDir()` as the application data directory derived from the platform data directory plus the configured bundle identifier; on Linux the underlying data directory uses $XDG_DATA_HOME when set. [Tauri](https://v2.tauri.app/ja/reference/javascript/api/namespacepath/?utm_source=chatgpt.com)

Your bundle identifier is:

```
dev.ppdidzkp.holderwallet
```

So this is ideal for tomorrow.

---

# Exact panel demonstration flow

Do this in this order:

1. **Demo website → System.** Show University, Employer and Verifier are online. Briefly explain that these are three independent backend services.
2. **Holder Wallet → Create Wallet.** Use a simple demo-only password you will remember. Do not explain the password as part of the cryptographic protocol; it only protects local wallet storage.
3. **Settings.** Confirm `University = http://127.0.0.1:8101`, `Employer = http://127.0.0.1:8102`, and `Verifier = http://127.0.0.1:8200`.
4. **Obtain Credential → Education.** Subject: `demo-holder-001`; code: `university-demo-code`. Authenticate, then issue credential.
5. **Obtain Credential → Employment.** Subject: `demo-holder-001`; code: `employer-demo-code`. Authenticate, then issue credential.
6. **Credentials page.** Show that there are exactly two credentials and point out that the UI exposes issuer/profile/definition metadata rather than salary, ISCED, holder secret, revocation ID or raw credential contents.
7. **Demo website → Verifier.** Set minimum income to `800000`, create a request, then copy its request ID.
8. **Holder → Private Verification.** Paste request ID → Inspect Request. Explain that the wallet first authenticates the signed verifier request and issuer definitions before consent.
9. **Consent screen.** This is probably your strongest review screen. Show “Verifier Will Learn”, “Proved Privately”, and “Remains Hidden”. Then approve.
10. **Proof generation.** Point out that proof generation happens inside Rust and raw credential/proof internals are not exposed to React.
11. **Verifier website.** It should poll the request state, detect `CONSUMED`, then retrieve the structured result. Show proof validity, predicates, same hidden-holder binding, issuer trust/authentication and `revocation_status = NOT_CHECKED`.
12. **Replay protection.** Go back to Holder → Private Verification and enter the same request ID again. Inspection should reject it as already consumed.

That is the complete story from **issuer → wallet → verifier request → consent → ZKP → verifier → replay protection**.

---

## Two timing details you absolutely need to remember

Your verification request lifetime is only:

```
300 seconds = 5 minutes
```

So **do not create the verifier request at the beginning of your presentation**. Create it only after both credentials have already been issued.

The wallet auto-lock period is:

```
600 seconds = 10 minutes
```

So if the professor asks questions for a long time before you reach verification, you may simply need to unlock the wallet again. That is expected behavior, not a failure.

---

## Do not issue the credentials twice in the same clean demo

This matters.

Wallet presentation selection requires exactly one matching credential for the requested:

```
profile
+ issuer DID
+ issuer definition digest
```

If you repeatedly issue the same credential against the same issuer bootstrap, you can create multiple matching credentials and make selection ambiguous.

So for tomorrow:

```
clean DEMO_ROOT
        ↓
bootstrap once
        ↓
create fresh isolated wallet
        ↓
issue Education once
        ↓
issue Employment once
        ↓
demo
```

If you want to rehearse the entire issuance flow again, reset the whole dedicated demo environment first:

```
rm -rf "$HOME/.ppdidzkp-review-demo"
```

then repeat bootstrap. Because the isolated wallet also lives underneath that demo environment, you get a completely clean run.

---

# What about the accidental B7 code?

For tomorrow, **do nothing with it**.

Do not call:

```
/v1/revocation-state
```

Do not attempt:

```
verify_presentation_with_revocation(...)
```

Do not attempt:

```
verify_presentation_b7(...)
```

Do not describe the live result as proving non-revocation.

Your panel-safe statement is:

> “The current complete application demonstration uses our frozen B5 compound proof. It proves the education condition, income threshold, current credential validity and equality of the hidden holder binding. Revocation in this flow remains explicitly `NOT_CHECKED`. We also have experimental B7 backend work for private non-revocation, but its full holder/verifier lifecycle is not part of this demonstration yet.”

That is accurate relative to what is currently in `main`.

---

## Final status after this audit

I would **not change the code tonight** unless your own end-to-end click-through reveals a concrete runtime issue.

The repository is currently in a substantially better state than during our previous audit:

```
Latest main                    ✅
Cargo formatting              ✅ CI
Full Rust workspace tests     ✅ CI
Clippy -D warnings            ✅ CI
Holder TypeScript/Vite build  ✅ CI
Demo-web npm install          ✅ CI
Demo-web tests                ✅ CI
Demo-web production build     ✅ CI
B5 HTTP path isolated         ✅
Verifier result persistence   ✅
Replay protection             ✅
Frontend proxies              ✅
Fresh demo runbook            ✅
B7 not required by UI         ✅
```

Your main task tonight should therefore be **one real click-through using exactly the commands above**, then stop touching the implementation. Tomorrow use a fresh `$HOME/.ppdidzkp-review-demo`, create the verification request only when you are ready to verify, and demo B5 end to end.

