GO ?= go

.PHONY: build test fmt lint vuln ci

build:
	$(GO) build ./...

test:
	$(GO) test -race ./...

fmt:
	golangci-lint fmt ./...

lint:
	golangci-lint run ./...

vuln:
	$(GO) tool govulncheck ./...

ci: lint build test vuln
