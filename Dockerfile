FROM rust:1.96-bookworm AS builder
WORKDIR /app

# Shared protocol/store crates live in the sibling kurobar-sync repo.
# Compose passes it as an additional build context named `sync`.
COPY --from=sync . /app/kurobar-sync
COPY . /app/kurobar-relay

WORKDIR /app/kurobar-relay
RUN cargo build --release -p kurobar-relay

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/kurobar-relay/target/release/kurobar-relay /usr/local/bin/kurobar-relay
EXPOSE 8787
CMD ["kurobar-relay"]
