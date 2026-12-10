# Build stage: pinned by digest in deploy/docker-compose.yml at deploy time.
FROM golang:1.26-alpine AS build
WORKDIR /src
ENV GO111MODULE=on CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
# -trimpath keeps build-host paths out of the binary: the emulator must not be
# able to leak a developer's directory layout in a panic trace.
RUN go build -trimpath -ldflags="-s -w" -o /out/deceptiond ./cmd/deceptiond
# The state directory is made here because the runtime image has no shell to
# make it with. It must exist in the image, owned by the runtime user: an
# empty named volume takes its ownership from the image's directory, and with
# no directory Docker creates the volume root-owned, so the nonroot process
# cannot write its evidence log and the container restart-loops.
RUN mkdir -p /out/state && chmod 0700 /out/state

# Runtime stage: distroless static, nonroot. No shell is present, so an
# attacker who finds a command-execution bug in the emulator lands in an image
# with nothing to execute.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/deceptiond /usr/local/bin/deceptiond
COPY --from=build --chown=65532:65532 /out/state /var/lib/deceptiond
# 65532 is distroless' nonroot uid. The emulator binds 2222, not 22, so no
# privileged port capability is needed.
USER 65532:65532
VOLUME ["/var/lib/deceptiond"]
EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/deceptiond"]
CMD ["-ssh-addr", "0.0.0.0:2222", "-state-dir", "/var/lib/deceptiond"]
