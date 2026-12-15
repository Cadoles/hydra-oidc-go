GOLANGCI_LINT ?= golangci-lint

.DEFAULT_GOAL := help

.PHONY: help fmt lint test build

help: ## List the available targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-6s %s\n", $$1, $$2}'

fmt: ## Format the code
	go fmt ./...

lint: ## Check go.mod and go.sum, and lint the code
	go mod tidy -diff
	go mod verify
	$(GOLANGCI_LINT) run

test: ## Run the unit tests
	go test -race ./...

build: ## Build the hydra-oidc binary
	CGO_ENABLED=0 go build -trimpath -o hydra-oidc ./cmd/hydra-oidc
