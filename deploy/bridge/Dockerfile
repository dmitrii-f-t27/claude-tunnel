ARG GO_IMAGE=golang:alpine
FROM ${GO_IMAGE} AS build

ENV GOTOOLCHAIN=auto
WORKDIR /src

COPY go.mod go.sum ./
COPY internal/bridge ./internal/bridge
COPY cmd/claude-tunnel-bridge ./cmd/claude-tunnel-bridge

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/claude-tunnel-bridge ./cmd/claude-tunnel-bridge

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 app

COPY --from=build /out/claude-tunnel-bridge /claude-tunnel-bridge

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/claude-tunnel-bridge"]
