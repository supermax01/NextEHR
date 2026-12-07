FROM rust:1.99-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p nextehr-server -p nextehr-eval

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 nextehr \
    && mkdir -p /data && chown nextehr:nextehr /data
COPY --from=builder /app/target/release/nextehr-server /usr/local/bin/nextehr-server
COPY --from=builder /app/target/release/nextehr-eval /usr/local/bin/nextehr-eval
USER nextehr
ENV NEXTEHR_ADDR=0.0.0.0:8080
ENV NEXTEHR_DB_PATH=/data/nextehr.db
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["nextehr-server", "--healthcheck"]
CMD ["nextehr-server"]
