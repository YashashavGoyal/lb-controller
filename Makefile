.PHONY: all build test run clean lint docker-build

APP_NAME = lb-controller
BIN_DIR = bin

all: test build

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags="-s -w" -o $(BIN_DIR)/$(APP_NAME) ./cmd/server

test:
	go test -v -race ./...

coverage:
	go test -v -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

run:
	go run ./cmd/server

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html

docker-build:
	docker build -t $(APP_NAME):latest .
