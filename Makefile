# GO111MODULE is pinned because this environment sets it to "off" globally,
# which makes every go command fail in a confusing way.
export GO111MODULE := on

GO       ?= go
PKGS     := ./...
FUZZTIME ?= 30s

.DEFAULT_GOAL := check

.PHONY: check fmt vet test cover fuzz fuzz-reset build run-local verify-docker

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
## round trip and its byte handling, and the untrusted-data fence.
##
## Reading the output: the exec count is not comparable between runs. Go caches
## each target's corpus under $(GOCACHE)/fuzz and reuses it, so a run starts
## from whatever the last one found. Measured on FuzzFenceJSON at a 10s budget:
## 760k execs from a 4-entry corpus, 722k from 106 entries, 410k from 133 --
## the rate falls as the corpus grows, with wide run-to-run variance either way.
##
## The engine also prints "0/sec" snapshots mid-run, which look like a hang and
## are not one: execs plateau for seconds at a time and then resume. The cause
## is not established -- it is NOT baseline-coverage gathering, which completes
## at elapsed 0s even with a 250-entry corpus. Treat a plateau as normal and
## the absolute counts as a floor, not a benchmark.
##
## Use `make fuzz-reset` for a number comparable to another clean run, at the
## cost of discarding the accumulated corpus.
##
## FuzzAppendPreservesBytes fsyncs a file per execution, so it manages
## thousands where the others manage millions. FuzzPreserveRawBytes covers the
## same logic as a pure function and carries the throughput.
fuzz:
	$(GO) test ./internal/emulator/sshpot/ -run XXX -fuzz '^FuzzShellRespond$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/sshpot/ -run XXX -fuzz '^FuzzParseStringPayload$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/evidence/ -run XXX -fuzz '^FuzzPreserveRawBytes$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/evidence/ -run XXX -fuzz '^FuzzAppendPreservesBytes$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/untrusted/ -run XXX -fuzz '^FuzzFence$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/untrusted/ -run XXX -fuzz '^FuzzFenceJSON$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/chainlog/ -run XXX -fuzz '^FuzzHash$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/attack/ -run XXX -fuzz '^FuzzMapNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/message/ -run XXX -fuzz '^FuzzFencedNeverLeaksAnObservation$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/agentauth/ -run XXX -fuzz '^FuzzLookupNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/capability/ -run XXX -fuzz '^FuzzMayWriteNeverPanics$$' -fuzztime $(FUZZTIME)

## discard the cached fuzz corpora for this module, so the next `make fuzz`
## reports a rate you can compare against another clean run
fuzz-reset:
	@dir="`$(GO) env GOCACHE`/fuzz/github.com/harshagv/artex-mirage"; \
	if [ -d "$$dir" ]; then \
		rm -rf "$$dir"; echo "cleared $$dir"; \
	else \
		echo "no cached corpus to clear"; \
	fi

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
