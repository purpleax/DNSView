# dnsview build: the Go engine (which is also the CLI) and the Mac app.

GOENV := GOOS=darwin GOARCH=arm64 CGO_ENABLED=0

# Xcode is used from its usual place without changing the system's choice
# of developer tools.
XCODE ?= /Applications/Xcode.app/Contents/Developer
XCB := DEVELOPER_DIR=$(XCODE) xcodebuild -project app/DNSView.xcodeproj -scheme DNSView -derivedDataPath build/xcode

.PHONY: build test app app-test ui-test race-test icon licences sign clean

# Builds the engine binary, which is also the CLI, to bin/dnsview.
build:
	cd engine && $(GOENV) go build -trimpath -o ../bin/dnsview ./cmd/dnsview

# Runs every Go test. They use a local test DNS server and pass offline.
test:
	cd engine && go vet ./... && go test -count=1 ./...

race-test:
	cd engine && go test -race -count=1 ./...

# Real WebKit, local API, disposable DNS and history fixtures.
ui-test:
	cd engine && DEVELOPER_DIR=$(XCODE) go test -tags ui -run '^TestEmbeddedUI$$' -count=1 -v ./api

# Builds build/DNSView.app with the engine inside it. The result is signed
# for this Mac only; "make sign" makes the copy to share.
app: build
	$(XCB) -configuration Release build
	rm -rf build/DNSView.app
	cp -R build/xcode/Build/Products/Release/DNSView.app build/DNSView.app

# Runs the Swift unit tests.
app-test: build
	$(XCB) -configuration Debug test

# Redraws the app icon.
icon:
	swift scripts/make-icon.swift app/DNSView/Assets.xcassets/AppIcon.appiconset

# Rewrites THIRD-PARTY-LICENSES.txt from the Go modules the engine is built
# from. Run it after changing a dependency.
licences:
	scripts/third-party-licences.sh > THIRD-PARTY-LICENSES.txt

# Signs build/DNSView.app with Developer ID, notarises and staples it, and
# packs it into build/DNSView-<version>.dmg.
# Needs NOTARY_PROFILE; see scripts/sign-and-notarise.sh.
sign: app
	scripts/sign-and-notarise.sh build/DNSView.app

clean:
	rm -rf bin build
