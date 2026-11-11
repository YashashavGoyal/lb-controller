.PHONY: all build test run migrate clean lint docker-build docs swag-install

APP_NAME = lb-controller
BIN_DIR = bin

all: test build

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags="-s -w" -o $(BIN_DIR)/$(APP_NAME) ./cmd/api

test:
	go test -v -race ./...

coverage:
	go test -v -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

run:
	go run ./cmd/api

# Schema migrations: make migrate (up), or e.g. make migrate ARGS="down 1" / ARGS=version
ARGS ?= up
migrate:
	go run ./cmd/migrate $(ARGS)

# Swagger: regenerate docs/{docs.go,swagger.json,swagger.yaml} from the handler annotations
# after any route change. Commit the result; the server serves it at /docs.
SWAG_VERSION = v1.16.4
SWAG = $(shell go env GOPATH)/bin/swag

swag-install:
	go install github.com/swaggo/swag/cmd/swag@$(SWAG_VERSION)

docs:
	$(SWAG) fmt -g cmd/api/main.go
	$(SWAG) init -g cmd/api/main.go -o docs --parseInternal

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html

docker-build:
	docker build -t $(APP_NAME):latest .
