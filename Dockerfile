# Multi-stage Cloud Run build for stateless dual-transport wuewu-mcp (MCP 2026-07-28)
FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock SKILL.md README.md ./
COPY sql ./sql
COPY src ./src

RUN cargo build --release --locked --bin wuewu-mcp

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/wuewu-mcp /usr/local/bin/wuewu-mcp

ENV HOST=0.0.0.0
ENV PORT=8080
EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/wuewu-mcp", "serve"]
