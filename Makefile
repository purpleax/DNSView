# dnsview build. The app and sign targets arrive with the Mac shell (checkpoint 8).

GOENV := GOOS=darwin GOARCH=arm64 CGO_ENABLED=0

.PHONY: build test clean

# Builds the engine binary, which is also the CLI, to bin/dnsview.
build:
	cd engine && $(GOENV) go build -trimpath -o ../bin/dnsview ./cmd/dnsview

# Runs every Go test. They use a local test DNS server and pass offline.
test:
	cd engine && go vet ./... && go test -count=1 ./...

clean:
	rm -rf bin
