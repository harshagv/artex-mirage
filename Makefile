# GO111MODULE is pinned because this environment sets it to "off" globally,
# which makes every go command fail in a confusing way.
export GO111MODULE := on

GO       ?= go
PKGS     := ./...
FUZZTIME ?= 30s

.DEFAULT_GOAL := check

# The ATT&CK resolution test skips without ARTEX's corpus, and `make qa`
# refuses a run with an unwaived skip. The corpus cannot be vendored (AGPL-3.0
# upstream, MITRE Terms of Use), so it is looked for in the XDG data directory
# when the variable is not already set. See docs/ARTEX-INTEGRATION.md.
ATTACK_DEFAULT := $(HOME)/.local/share/artex-mirage/attack.json
ifeq ($(ARTEX_ATTACK_JSON),)
ifneq ($(wildcard $(ATTACK_DEFAULT)),)
export ARTEX_ATTACK_JSON := $(ATTACK_DEFAULT)
endif
endif

# QA_BASE is what `make qa` checks the suite was not weakened against. HEAD
# compares uncommitted work with the last commit; on a branch, set it to the
# branch point (QA_BASE=main), or the gate compares a commit with itself and
# the integrity check has nothing to find.
QA_BASE ?= HEAD
QA_OUT  ?= .qa
# Set to a credential registry to require every waiver's approver to be a qa
# or operator agent, or human:<name>.
QA_AGENTS ?=

.PHONY: check fmt vet test cover fuzz fuzz-reset build run-local verify-docker qa qa-ratchet trace-commit \
	start stop restart status report console archive \
	verify verify-detection verify-credentials verify-isolation verify-artex-lab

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

## unit, protocol and guard tests; no Docker needed. internal/pgstore and
## cmd/mirage-pg start a throwaway PostgreSQL: they need its binaries
## (brew install postgresql@17, or MIRAGE_PG_BIN) and fail without them.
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
	$(GO) test ./internal/testintegrity/ -run XXX -fuzz '^FuzzSnapshotNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/proposal/ -run XXX -fuzz '^FuzzADiffAppliesBack$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/coverage/ -run XXX -fuzz '^FuzzParseNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/readiness/ -run XXX -fuzz '^FuzzParseEventsNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/probe/ -run XXX -fuzz '^FuzzNormaliseNeverPanics$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/sshpot/ -run XXX -fuzz '^FuzzIdentNeverAcceptsAnInvalidLine$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/telnetpot/ -run XXX -fuzz '^FuzzTelnetLayer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/ftppot/ -run XXX -fuzz '^FuzzParsePort$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/httppot/ -run XXX -fuzz '^FuzzReadRequest$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/smtppot/ -run XXX -fuzz '^FuzzParsePath$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/redispot/ -run XXX -fuzz '^FuzzReadCommand$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/mysqlpot/ -run XXX -fuzz '^FuzzParseResponse$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/smbpot/ -run XXX -fuzz '^FuzzMessages$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/k8spot/ -run XXX -fuzz '^FuzzAnswer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/k8spot/ -run XXX -fuzz '^FuzzDecodeProto$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/dockerpot/ -run XXX -fuzz '^FuzzAnswer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/dockerpot/ -run XXX -fuzz '^FuzzCommand$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/imdspot/ -run XXX -fuzz '^FuzzAnswer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/emulator/webbait/ -run XXX -fuzz '^FuzzAnswer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/cloudmeta/ -run XXX -fuzz '^FuzzParseLine$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/kubeapi/ -run XXX -fuzz '^FuzzParseLine$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/trace/ -run XXX -fuzz '^FuzzPatchPaths$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/scenario/ -run XXX -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/scope/ -run XXX -fuzz '^FuzzHTTPRuleNeverClimbsOut$$' -fuzztime $(FUZZTIME)
	$(GO) test ./internal/correlate/ -run XXX -fuzz '^FuzzLitIsInert$$' -fuzztime $(FUZZTIME)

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
	$(GO) build -trimpath -o bin/qagate ./cmd/qagate
	$(GO) build -trimpath -o bin/mirage-probe ./cmd/mirage-probe
	$(GO) build -trimpath -o bin/mirage-lifecycle ./cmd/mirage-lifecycle
	$(GO) build -trimpath -o bin/mirage-pg ./cmd/mirage-pg
	$(GO) build -trimpath -o bin/mirage-scenario ./cmd/mirage-scenario
	$(GO) build -trimpath -o bin/mirage-correlate ./cmd/mirage-correlate
	$(GO) build -trimpath -o bin/mirage-netcheck ./cmd/mirage-netcheck
	$(GO) build -trimpath -o bin/mirage-relay ./cmd/mirage-relay
	$(GO) build -trimpath -o bin/mirage-console ./cmd/mirage-console
	$(GO) build -trimpath -o bin/mirage-agent ./cmd/mirage-agent

## Team 1's release gate: run the suite, then judge it. Exits 0 READY,
## 1 NOT_READY, 2 if the gate itself could not run -- that is qagate's status.
## make reports any failing recipe as its own exit 2, so read the "qagate:"
## line, not make's status, to tell NOT_READY from a gate that did not run.
## The report is written to $(QA_OUT)/readiness.md and .json.
##
## The base tree is extracted outside the repository, not under it: the
## forbidden-imports guard walks the module, and a second copy of the source
## inside it would be judged by paths that do not match its exceptions.
## `go test` exiting non-zero is expected when something fails and is not
## this recipe's verdict -- the gate reads the failures from the JSON.
qa:
	@set -e; \
	base=`mktemp -d`; trap 'rm -rf "$$base"' EXIT; \
	git archive --format=tar $(QA_BASE) | tar -x -C "$$base"; \
	mkdir -p $(QA_OUT); \
	echo "qa: base `git rev-parse --short $(QA_BASE)`, head `git describe --always --dirty`"; \
	$(GO) test -race -count=1 -json -covermode=atomic -coverprofile=$(QA_OUT)/cover.out $(PKGS) > $(QA_OUT)/test.json || true; \
	$(GO) build -trimpath -o bin/qagate ./cmd/qagate; \
	status=0; ./bin/qagate -test-json $(QA_OUT)/test.json -coverprofile $(QA_OUT)/cover.out \
		-base-dir "$$base" -base-rev `git rev-parse --short $(QA_BASE)` -head-rev `git describe --always --dirty` \
		-report-json $(QA_OUT)/readiness.json -report-md $(QA_OUT)/readiness.md \
		$(if $(QA_AGENTS),-agents-file $(QA_AGENTS)) || status=$$?; \
	sed -n '1,/^## Coverage/p' $(QA_OUT)/readiness.md | sed '$$d'; exit $$status

## raise coverage floors to what the suite achieves now, minus a 2-point
## margin. Never lowers one: lowering a floor is a weakening and needs a waiver.
qa-ratchet:
	@mkdir -p $(QA_OUT)
	$(GO) test -count=1 -covermode=atomic -coverprofile=$(QA_OUT)/cover.out $(PKGS) >/dev/null
	$(GO) run ./cmd/qagate -ratchet -coverprofile $(QA_OUT)/cover.out

## Write a commit's id, message and changed files where mirage-lifecycle
## reads them (remediate, verify), and the lab manifest as it was before and
## after the commit (a lab fix that removes an introduced patch, P9d). git runs here, not in a Go binary: the
## module forbids os/exec outside the emulator's own process. Refuses a
## commit that is not in HEAD's history -- verifying a fix that is not on
## the branch being released would verify nothing.
TRACE_REV ?= HEAD
TRACE_OUT ?= $(QA_OUT)/trace
trace-commit:
	@set -e; \
	git cat-file -e '$(TRACE_REV)^{commit}'; \
	git merge-base --is-ancestor '$(TRACE_REV)' HEAD || { echo "trace: $(TRACE_REV) is not in HEAD's history"; exit 1; }; \
	mkdir -p $(TRACE_OUT); \
	git show -s --format=%H%n%B '$(TRACE_REV)' > $(TRACE_OUT)/commit-msg; \
	git diff-tree --root --no-commit-id --name-only -r '$(TRACE_REV)' > $(TRACE_OUT)/commit-files; \
	rm -f $(TRACE_OUT)/manifest-before.json $(TRACE_OUT)/manifest-after.json; \
	if git cat-file -e '$(TRACE_REV)^:deploy/lab/manifest.json' 2>/dev/null; then git show '$(TRACE_REV)^:deploy/lab/manifest.json' > $(TRACE_OUT)/manifest-before.json; fi; \
	if git cat-file -e '$(TRACE_REV):deploy/lab/manifest.json' 2>/dev/null; then git show '$(TRACE_REV):deploy/lab/manifest.json' > $(TRACE_OUT)/manifest-after.json; fi; \
	echo "trace: `head -1 $(TRACE_OUT)/commit-msg` -> $(TRACE_OUT)/commit-msg, commit-files, and the lab manifest before and after it"

## run bound to loopback, never accepting auth
run-local: build
	./bin/deceptiond -ssh-addr 127.0.0.1:2222 -state-dir ./.state -accept-after 0

## the gate that turns the isolation story from intent into fact
verify-docker:
	./scripts/verify-docker.sh

## Run the honeypot as a service, day to day (scripts/honeypot.sh,
## docs/OPERATIONS.md). Its data is in ~/.local/share/artex-mirage/honeypot,
## or MIRAGE_HOME. start and restart build first.
start restart: build
	@scripts/honeypot.sh $@
stop status report console archive:
	@scripts/honeypot.sh $@

## Does this build still do its job? Both checks run on loopback, on ports of
## their own, so they can run beside a honeypot in use. Each run gets a dated
## directory in .state/checks, or VERIFY_DIR (one check at a time).
verify: verify-detection verify-credentials

## known attacks are caught, classified and reported (scripts/verify-detection.sh)
verify-detection: build
	scripts/verify-detection.sh $(VERIFY_DIR)

## a planted credential is followed from the decoy that gave it out to the one
## it is used on (scripts/verify-credentials.sh)
verify-credentials: build
	scripts/verify-credentials.sh $(VERIFY_DIR)

## what each of the three lab environments (deploy/lab/compose.yml) can and
## cannot reach, recorded from inside each (scripts/verify-isolation.sh).
## Needs Docker. VERIFY_KEEP=1 leaves the lab running afterwards.
verify-isolation:
	scripts/verify-isolation.sh

## verify-isolation with the real ARTEX lab in B (deploy/lab/compose.artex.yml):
## also checked from ARTEX's position and from inside its nested engine. Needs
## the images of scripts/build-artex-lab.sh (docs/P9b-ARTEX-LAB.md).
verify-artex-lab:
	VERIFY_ARTEX=1 scripts/verify-isolation.sh
