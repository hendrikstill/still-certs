# syntax=docker/dockerfile:1
#
# Minimal, non-root image: a static binary on distroless/static (CA certificates, /etc/passwd,
# no shell, no package manager). Base images are pinned by digest; Dependabot keeps them current.
#
#   podman build -f Containerfile --build-arg VERSION=v1.2.3 -t still-certs .

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false \
      -ldflags "-w -X github.com/hendrikstill/still-certs/internal/version.Version=${VERSION}" \
      -o /out/still-certs ./cmd/still-certs \
 && mkdir -p /out/state

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=""
LABEL org.opencontainers.image.title="still-certs" \
      org.opencontainers.image.description="Internal CA with ACME, approvals and a tamper-evident audit log" \
      org.opencontainers.image.source="https://github.com/hendrikstill/still-certs" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/still-certs /usr/bin/still-certs
# State directory for the SQLite file in single-node setups; mount a volume here.
COPY --from=build --chown=65532:65532 --chmod=0750 /out/state /var/lib/still-certs
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/bin/still-certs"]
CMD ["serve", "-config", "/etc/still-certs/config.yaml"]
