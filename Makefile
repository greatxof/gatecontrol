.PHONY: all dev build-web build-win build-linux test coverage quality clean

all: build-web build-linux

dev:
	powershell -ExecutionPolicy Bypass -File build.ps1 dev

build-web:
	cd web && npm install && npm run build

build-win: build-web
	go build -o bin/gatecontrold.exe ./cmd/gatecontrold

build-linux: build-web
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/gatecontrold-linux-amd64 ./cmd/gatecontrold

test:
	go test -v ./internal/...

coverage:
	go vet ./...
	go test -covermode=atomic -coverprofile=coverage.out ./internal/... ./cmd/...
	go tool cover -func=coverage.out | tail -n 1

quality: coverage
	cd web && npm run typecheck
	sonar-scanner -Dsonar.qualitygate.wait=true

clean:
	rm -rf bin dev-sandbox web/dist
