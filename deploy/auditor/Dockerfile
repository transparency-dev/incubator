# Generic immutable vindex-auditor image with bundled reference WASM MapFns.
FROM golang:1.27.5-alpine AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY vindex/ ./vindex/

# Build with CGO_ENABLED=0 so Pebble uses Go's allocator under GOMEMLIMIT
# instead of glibc per-thread malloc arenas (which can inflate RSS 2-4x).
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o /bin/vindex-auditor ./vindex/cmd/vindex-auditor

RUN mkdir -p /bin/wasm \
    && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -buildmode=c-shared -o /bin/wasm/sumdb.wasm ./vindex/mapfn/examples/sumdb \
    && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -buildmode=c-shared -o /bin/wasm/mtc-v8.wasm ./vindex/mapfn/examples/mtc/v8 \
    && GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -buildmode=c-shared -o /bin/wasm/ct.wasm ./vindex/mapfn/examples/ct

FROM alpine:3.21 AS vindex-auditor

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 65532 -S vindex \
    && adduser -u 65532 -S -G vindex -h /data vindex \
    && mkdir -p /data/db /etc/vindex/wasm /etc/vindex/keys \
    && chown -R 65532:65532 /data

COPY --from=builder /bin/vindex-auditor /usr/local/bin/vindex-auditor
COPY --from=builder /bin/wasm/ /etc/vindex/wasm/

USER 65532:65532
WORKDIR /data
EXPOSE 9090

ENTRYPOINT ["/usr/local/bin/vindex-auditor"]
CMD []
