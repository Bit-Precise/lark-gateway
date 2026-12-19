ARG NODE_IMAGE=node:24-bookworm-slim
ARG GO_IMAGE=golang:1.26-bookworm
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS server
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY spec.go openapi.yaml ./
COPY docs/openapi.admin.yaml docs/openapi.user.yaml ./docs/
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/lark-gateway ./cmd/lark-gateway

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=server /out/lark-gateway /usr/local/bin/lark-gateway
COPY --from=web /src/web/dist /app/web/dist
ENV LARK_GATEWAY_DB=/data/gateway.db
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/lark-gateway"]
