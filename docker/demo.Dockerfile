# Demo-only image: University (8101), Employer (8102), Verifier (8200) and the
# demo website (5173). The holder wallet (Tauri GUI) runs on the host.

FROM rust:1.95-bookworm AS rust-build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
COPY apps/university-issuer ./apps/university-issuer
COPY apps/employer-issuer ./apps/employer-issuer
COPY apps/verifier-service ./apps/verifier-service
# The workspace lists the Tauri crate as a member; a stub keeps manifest loading
# working without shipping the wallet into this image.
RUN mkdir -p apps/holder-wallet/src-tauri/src \
 && printf '[package]\nname = "holder-wallet-stub"\nversion = "0.0.0"\nedition = "2021"\n' > apps/holder-wallet/src-tauri/Cargo.toml \
 && touch apps/holder-wallet/src-tauri/src/lib.rs
RUN cargo build --release -p university-issuer -p employer-issuer -p verifier-service \
 && mkdir /out \
 && cp target/release/university-issuer target/release/employer-issuer target/release/verifier-service /out/

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=rust-build /out/ /usr/local/bin/
WORKDIR /app/demo-web
COPY apps/demo-web/package.json apps/demo-web/package-lock.json ./
RUN npm ci
COPY apps/demo-web ./
COPY docker/demo-entrypoint.sh /usr/local/bin/demo-entrypoint.sh
RUN chmod +x /usr/local/bin/demo-entrypoint.sh
EXPOSE 5173 8101 8102 8200
ENTRYPOINT ["/usr/local/bin/demo-entrypoint.sh"]
