# syntax=docker/dockerfile:1

FROM rust:1.91-bookworm AS builder

WORKDIR /build

# Cache dependency compilation separately from source changes
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs
RUN cargo build --release --locked && rm -rf src

COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release --locked --bin ttcp-sso-mock

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /etc/ttcp-sso-mock /var/lib/ttcp-sso-mock \
    && chown -R app:app /etc/ttcp-sso-mock /var/lib/ttcp-sso-mock

COPY --from=builder /build/target/release/ttcp-sso-mock /usr/local/bin/ttcp-sso-mock
COPY config.example.yaml /etc/ttcp-sso-mock/config.example.yaml

ENV SSO_MOCK_BIND=0.0.0.0:8090

USER 10001:10001
EXPOSE 8090

ENTRYPOINT ["/usr/local/bin/ttcp-sso-mock"]
