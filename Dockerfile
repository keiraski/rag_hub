FROM oven/bun:1-alpine AS ui-builder
WORKDIR /web
COPY web/ ./
RUN if [ -f package.json ]; then bun install --frozen-lockfile && bun run build; else mkdir -p dist; fi

FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi
COPY . .
COPY --from=ui-builder /web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/rag-hub ./cmd/rag-hub

FROM alpine:3.20
RUN addgroup -g 10001 -S appgroup \
    && adduser -u 10001 -S appuser -G appgroup \
    && apk add --no-cache ca-certificates tzdata \
    && mkdir -p /app/certs /app/demo_data \
    && chown -R appuser:appgroup /app

WORKDIR /app
COPY --from=go-builder /out/rag-hub /app/rag-hub
COPY --chown=appuser:appgroup certs/russian_trusted_root_ca.pem /app/certs/russian_trusted_root_ca.pem
COPY --chown=appuser:appgroup demo_data /app/demo_data

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/app/rag-hub"]
