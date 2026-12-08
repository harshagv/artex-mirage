# GO111MODULE is pinned because this environment sets it to "off" globally,
# which makes every go command fail in a confusing way.
export GO111MODULE := on

GO       ?= go
PKGS     := ./...
FUZZTIME ?= 30s

.DEFAULT_GOAL := check

.PHONY: check fmt vet test cover fuzz build run-local verify-docker

## fmt, vet and test: the pre-commit gate
check: fmt vet test

## fail if anything is unformatted
fmt:
	@unformatted=`gofmt -l .`; \
	if [ -n "$$unformatted" ]; then \
		echo "unformatted files:"; echo "$$unformatted"; exit 1; \
	fi; \
	echo "fmt: clean"

vet:
	$(GO) vet $(PKGS)

## unit, protocol and guard tests; no Docker needed
test:
	$(GO) test -race -count=1 $(PKGS)

cover:
	$(GO) test -race -count=1 -coverprofile=coverage.out $(PKGS)
	$(GO) tool cover -func=coverage.out | tail -1

## fuzz everything an attacker can reach: the protocol parsers, the evidence
## round trip, and the untrusted-data fence
fuzz:
	$(GO) test ./internal/emulator/sshpot/ -run XXX -fuzz '^FuzzShellRespond$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/sshpot/ -run XXX -fuzz '^FuzzParseStringPayload$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/evidence/ -run XXX -fuzz '^FuzzAppendPreservesBytes$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/mcp/ -run XXX -fuzz '^FuzzFence$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/mcp/ -run XXX -fuzz '^FuzzFenceJSON$$' -fuzztime $(FUZZTIME)

build:
	$(GO) build -trimpath -o bin/deceptiond ./cmd/deceptiond

## run bound to loopback, never accepting auth
run-local: build
	./bin/deceptiond -ssh-addr 127.0.0.1:2222 -state-dir ./.state -accept-after 0

## the gate that turns the isolation story from intent into fact
verify-docker:
	@command -v docker >/dev/null 2>&1 || { echo "docker is not installed; isolation remains UNVERIFIED"; exit 1; }
	docker compose -f deploy/docker-compose.yml build
	docker compose -f deploy/docker-compose.yml up -d
	@sleep 5
	@echo "--- the image must contain no shell ---"
	@docker compose -f deploy/docker-compose.yml exec -T deceptiond id >/dev/null 2>&1 \
		&& { echo "FAIL: a shell is available in the image"; exit 1; } \
		|| echo "OK: no shell in the image"
	@echo "--- the evidence chain must verify inside the container ---"
	docker compose -f deploy/docker-compose.yml exec -T deceptiond \
		/usr/local/bin/deceptiond -verify /var/lib/deceptiond/evidence.jsonl
	docker compose -f deploy/docker-compose.yml down
