# PP-DID-ZKP Iteration 4 PoC

This is the local execution gate for the frozen cryptographic core of the final-year project **Privacy-Preserving Decentralized Identity (DID) Verification Framework Using ZKP**.

It pins AnonCreds v2 / `credx` to revision:

`691297a7f9ffcc1f51a5d30741086402d64544c9`

and Rust to `1.95.0`, matching the stable toolchain available when the pinned upstream commit's CI passed.

## Arch Linux setup

```bash
sudo pacman -Syu --needed base-devel git rustup
rustup toolchain install 1.95.0
rustup component add rustfmt clippy --toolchain 1.95.0
```

If `rustup` is already installed, skip the package installation for it.

## Run

```bash
cd ppdidzkp_iteration4_poc
cargo generate-lockfile
./run.sh
```

The first build may take a while because Cargo has to fetch and compile the pinned cryptographic dependency tree.

## Success criterion

The program must end with:

```text
ALL ITERATION-4 POC CHECKS PASSED
```

It also prints proof-generation time, verification time, and serialized proof size, and saves the terminal log under `results/`.

## What the PoC validates

- two independent BBS issuers
- one wallet-generated blind `holder_link_secret`
- equality of that hidden secret across education and employment credentials
- hidden ISCED range proof
- hidden income threshold proof
- four hidden credential-validity inequalities
- 256-bit session nonce binding
- full verification-request digest binding through `PresentationSchema.id`
- independent verifier schema reconstruction
- JSON round-trip of `IssuerPublic<BbsScheme>`
- BARE presentation serialization
- issuer secret-state persistence round-trip
- negative tests for wrong nonce, changed policy/context, wrong issuer key, different link secrets, low ISCED, low income, expired/not-yet-valid credentials, and tampered presentation bytes

## Important interpretation

This PoC intentionally uses the **frozen bootstrap `IssuerPublic<BbsScheme>` snapshot** as the signature-statement public definition. The current `credx` type also contains a mutable revocation accumulator. Revocation is handled as separate dynamic state in the final architecture; it must not silently change the trusted credential-definition identity.
