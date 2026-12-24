# Paddock hub container image: distroless, non-root, nothing but the binary.
#   docker build -f packaging/container/Dockerfile -t paddock-hub .
#   docker run -d --name paddock-hub -p 8080:8080 -v paddock-data:/data paddock-hub
# Data (database, hub key, settings) lives in /data: keep it on a volume.
# Settings come from PADDOCK_* variables or PADDOCK_*_FILE secret files
# (Docker/Kubernetes secrets); see docs/container.md.

# Base images are pinned by digest (multi-arch index). To update: crane digest <image:tag>
# (or docker buildx imagetools inspect), and keep the tag in sync for readers.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src/go
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/yotelohago/paddock/go/internal/agent.Version=$VERSION" \
      -o /out/paddock ./cmd/paddock \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/paddock /paddock
# 65532 = distroless "nonroot"; the hub keeps its files 0600/0700 in here.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/data /data
ENV PADDOCK_DB_PATH=/data/paddock.db \
    PADDOCK_LISTEN=:8080 \
    PADDOCK_BONJOUR=off
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["/paddock", "hub", "healthcheck"]
ENTRYPOINT ["/paddock"]
CMD ["hub", "run"]
