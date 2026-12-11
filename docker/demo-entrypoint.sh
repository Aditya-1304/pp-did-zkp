#!/usr/bin/env bash
# Runs inside the container: fresh bootstrap of every service, then serve.
set -euo pipefail

D=/demo
rm -rf "$D"; mkdir -p "$D"
NOW="$(date -u +%s)"
UNTIL="$((NOW + 31536000))"

cat > "$D/university-subjects.json" <<'JSON'
[{"local_subject_ref":"demo-holder-001","demo_auth_code":"university-demo-code",
  "degree_name":"Bachelor of Technology","field_of_study":"Computer Science",
  "isced_level":6,"graduation_day":19000,"valid_from_day":18000,"valid_until_day":30000}]
JSON
cat > "$D/employer-subjects.json" <<'JSON'
[{"local_subject_ref":"demo-holder-001","demo_auth_code":"employer-demo-code",
  "annual_income_inr":1200000,"employment_start_day":18000,
  "valid_from_day":18000,"valid_until_day":30000}]
JSON

echo "[demo] bootstrapping university / employer / verifier..."
university-issuer bootstrap --state-dir "$D/university-state" \
  --master-secret-file "$D/university-master.key" \
  --did did:web:university.example --valid-from "$NOW" --valid-until "$UNTIL" >/dev/null
employer-issuer bootstrap --state-dir "$D/employer-state" \
  --master-secret-file "$D/employer-master.key" \
  --did did:web:employer.example --valid-from "$NOW" --valid-until "$UNTIL" >/dev/null
verifier-service bootstrap --state-dir "$D/verifier-state" \
  --master-secret-file "$D/verifier-master.key" \
  --did did:web:verifier.example --audience http://127.0.0.1:8200 \
  --education-did-file "$D/university-state/did.json" \
  --education-definition-file "$D/university-state/issuer-definition.json" \
  --employment-did-file "$D/employer-state/did.json" \
  --employment-definition-file "$D/employer-state/issuer-definition.json" >/dev/null

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM

university-issuer serve --state-dir "$D/university-state" \
  --master-secret-file "$D/university-master.key" \
  --subjects-file "$D/university-subjects.json" --listen 0.0.0.0:8101 & pids+=($!)
employer-issuer serve --state-dir "$D/employer-state" \
  --master-secret-file "$D/employer-master.key" \
  --subjects-file "$D/employer-subjects.json" --listen 0.0.0.0:8102 & pids+=($!)
verifier-service serve --state-dir "$D/verifier-state" \
  --master-secret-file "$D/verifier-master.key" --listen 0.0.0.0:8200 & pids+=($!)

for p in 8101 8102 8200; do
  until curl -fsS "http://127.0.0.1:$p/health" >/dev/null 2>&1; do sleep 0.3; done
done
echo "[demo] backends healthy"

cd /app/demo-web
npx vite --host 0.0.0.0 & pids+=($!)

wait -n
echo "[demo] a service exited; shutting down" >&2
exit 1
