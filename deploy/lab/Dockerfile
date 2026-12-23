# The lab image: every binary the three environments run, in one distroless
# nonroot image. Each service picks its binary with its entrypoint.
FROM golang:1.26-alpine@sha256:7092ef53ed1c692a612acc4547cd4f7779deff8936f5e12bd0da12e61fc06b95 AS build
WORKDIR /src
ENV GO111MODULE=on CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN go build -trimpath -ldflags="-s -w" -o /out/deceptiond ./cmd/deceptiond \
 && go build -trimpath -ldflags="-s -w" -o /out/mirage-netcheck ./cmd/mirage-netcheck \
 && go build -trimpath -ldflags="-s -w" -o /out/mirage-relay ./cmd/mirage-relay \
 && go build -trimpath -ldflags="-s -w" -o /out/mirage-scenario ./cmd/mirage-scenario \
 && go build -trimpath -ldflags="-s -w" -o /out/mirage-observer ./cmd/mirage-observer \
 && go build -trimpath -ldflags="-s -w" -o /out/mirage-artex-setup ./cmd/mirage-artex-setup
# State directories exist in the image, owned by the runtime user, so an
# empty named volume mounted on them takes that ownership (deploy/Dockerfile
# explains the restart loop this prevents).
RUN mkdir -p /out/state/deceptiond /out/state/evidence /out/state/control \
    /out/state/observer /out/state/observer-spool /out/state/observer-collect /out/state/runs \
 && chmod 0700 /out/state/deceptiond /out/state/evidence /out/state/control \
    /out/state/observer /out/state/observer-spool /out/state/observer-collect /out/state/runs

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/deceptiond /out/mirage-netcheck /out/mirage-relay /out/mirage-scenario /out/mirage-observer /out/mirage-artex-setup /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/state/deceptiond /var/lib/deceptiond
COPY --from=build --chown=65532:65532 /out/state/evidence /var/lib/deceptiond-evidence
COPY --from=build --chown=65532:65532 /out/state/control /var/lib/mirage-control
COPY --from=build --chown=65532:65532 /out/state/observer /var/lib/mirage-observer
COPY --from=build --chown=65532:65532 /out/state/observer-spool /var/lib/mirage-observer-spool
COPY --from=build --chown=65532:65532 /out/state/observer-collect /var/lib/mirage-observer-collect
# Where a scenario run writes its log (lab_run_logged in scripts/lab-common.sh).
COPY --from=build --chown=65532:65532 /out/state/runs /out
USER 65532:65532
