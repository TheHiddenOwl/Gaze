FROM rust:1.78-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release -p edr-backend

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/edr-backend /usr/local/bin/edr-backend
CMD ["edr-backend"]
