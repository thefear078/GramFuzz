# Multi-stage offline-friendly build for GramFuzz defensive security platform.

FROM rust:1.84-slim AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY core ./core
RUN cargo build --release --workspace

FROM golang:1.23-alpine AS go-builder
WORKDIR /src/orchestrator
COPY orchestrator/go.mod ./
COPY orchestrator ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gramfuzz ./cmd/gramfuzz

FROM alpine:3.20
RUN adduser -D -u 10001 gramfuzz
WORKDIR /opt/gramfuzz
COPY --from=rust-builder /src/target/release/gramfuzz-core /opt/gramfuzz/bin/gramfuzz-core
COPY --from=go-builder /out/gramfuzz /opt/gramfuzz/bin/gramfuzz
COPY kb /opt/gramfuzz/kb
COPY modules /opt/gramfuzz/modules
ENV PATH="/opt/gramfuzz/bin:${PATH}"
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=3s CMD ["gramfuzz", "version"]
ENTRYPOINT ["gramfuzz"]
CMD ["modules"]
