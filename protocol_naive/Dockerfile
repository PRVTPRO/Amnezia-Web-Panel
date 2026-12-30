# Match the toolchain used by the upstream v1.14.11 release workflow.
FROM golang:1.26.12-alpine AS builder

ARG SING_BOX_VERSION=v1.14.11
# proxy.golang.org downloads module archives from storage.googleapis.com,
# which is unreachable from some VPS networks. go.sum still verifies content.
ARG GOPROXY=https://goproxy.io,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
RUN apk add --no-cache git build-base \
    && git clone --depth 1 --branch "${SING_BOX_VERSION}" \
        https://github.com/SagerNet/sing-box.git .

ENV CGO_ENABLED=0
RUN set -ex \
    && export TAGS="with_gvisor,with_wireguard,with_v2ray_api" \
    && export LDFLAGS_SHARED="$(cat release/LDFLAGS)" \
    && export VERSION="${SING_BOX_VERSION#v}" \
    && go build -v -trimpath -p 2 -tags "$TAGS" \
        -o /go/bin/sing-box \
        -ldflags "-X \"github.com/sagernet/sing-box/constant.Version=$VERSION\" $LDFLAGS_SHARED -s -w -buildid=" \
        ./cmd/sing-box

FROM alpine:3.23
RUN apk add --no-cache --upgrade bash tzdata ca-certificates curl nftables
COPY --from=builder /go/bin/sing-box /usr/local/bin/sing-box
ENTRYPOINT ["sing-box"]
