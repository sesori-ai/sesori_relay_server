# Multi-stage build for Go relay server
# Stage 1: Builder
FROM golang:1.27.5-alpine3.25@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

WORKDIR /build

# Install build dependencies
RUN apk add --no-cache git ca-certificates

# Copy go.mod and go.sum first for better layer caching
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build relay server
RUN CGO_ENABLED=0 go build -o /relay ./cmd/relay/

# Stage 2: Runtime
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# Install runtime dependencies
RUN apk add --no-cache ca-certificates

# sops decrypts env/app/prod.env into the relay's env at startup with SOPS_AGE_KEY (from the App Platform env).
# A pinned release binary, checked by sha256.
# ponytail: linux amd64 only, which is what App Platform runs.
RUN wget -qO /usr/local/bin/sops https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64 \
    && echo "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b  /usr/local/bin/sops" | sha256sum -c - \
    && chmod 755 /usr/local/bin/sops

# Create non-root user
RUN addgroup -g 1000 relay && \
    adduser -D -u 1000 -G relay relay

# Copy binary from builder
COPY --from=builder /relay /usr/local/bin/relay

# Set ownership
RUN chown relay:relay /usr/local/bin/relay

# The encrypted prod env (readable by the relay user; only SOPS_AGE_KEY can decrypt it)
COPY env/app/prod.env /app/env/app/prod.env

# Switch to non-root user
USER relay

# Expose port
EXPOSE 8080

# Start the relay with the decrypted prod env. Without SOPS_AGE_KEY, sops can't decrypt and the container exits.
# --same-process replaces sops with the relay, so the relay receives the platform's stop signals directly.
ENTRYPOINT ["sops", "exec-env", "--same-process", "/app/env/app/prod.env"]
CMD ["relay --addr :8080"]
