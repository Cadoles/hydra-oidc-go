GOLANGCI_LINT ?= golangci-lint

# The checks of the go workflow of Cadoles/actions (CI-006), with the shared
# configuration of Cadoles/standards at the commit that workflow uses.
STANDARDS_REF ?= 0faf612a900a9ccc848c8878e0e4ff57b389a4b2
GOLANGCI_CONFIG := .cache/golangci-$(STANDARDS_REF).yml

.DEFAULT_GOAL := help

.PHONY: help fmt lint test build

help: ## List the available targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-6s %s\n", $$1, $$2}'

fmt: ## Format the code
	go fmt ./...

lint: $(GOLANGCI_CONFIG) ## Run the lint checks of the go workflow
	go mod tidy -diff
	go mod verify
	$(GOLANGCI_LINT) run --config $(GOLANGCI_CONFIG) ./...

test: ## Run the test checks of the go workflow
	go test -race ./...

build: ## Run the build checks of the go workflow, then build the hydra-oidc binary
	go build ./...
	CGO_ENABLED=0 go build -trimpath -o hydra-oidc ./cmd/hydra-oidc

$(GOLANGCI_CONFIG):
	mkdir -p $(@D)
	curl -fsSL -o $@ https://raw.githubusercontent.com/Cadoles/standards/$(STANDARDS_REF)/configs/go/.golangci.yml
