FROM golang:1.26-alpine AS builder

ARG SING_BOX_VERSION=v1.14.11
WORKDIR /src
RUN apk add --no-cache git build-base \
    && git clone --depth 1 --branch "${SING_BOX_VERSION}" \
        https://github.com/SagerNet/sing-box.git .

ENV CGO_ENABLED=0
RUN set -ex \
    && export TAGS="$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_v2ray_api" \
    && export LDFLAGS_SHARED="$(cat release/LDFLAGS)" \
    && export VERSION="${SING_BOX_VERSION#v}" \
    && go build -v -trimpath -tags "$TAGS" \
        -o /go/bin/sing-box \
        -ldflags "-X \"github.com/sagernet/sing-box/constant.Version=$VERSION\" $LDFLAGS_SHARED -s -w -buildid=" \
        ./cmd/sing-box

FROM alpine:3.23
RUN apk add --no-cache --upgrade bash tzdata ca-certificates curl nftables
COPY --from=builder /go/bin/sing-box /usr/local/bin/sing-box
ENTRYPOINT ["sing-box"]
