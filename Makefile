.PHONY: gen test lint fuzz build lambda bench e2e

BIN        := bin
FUZZTIME   ?= 10s

gen:
	go generate ./...

# -race needs cgo, so tests run with CGO_ENABLED=1; release builds stay static.
test:
	CGO_ENABLED=1 go test -race ./...

lint:
	golangci-lint run ./...

# go test -fuzz accepts a single target per run, so loop over every Fuzz* function.
fuzz:
	@for pkg in $$(go list ./...); do \
		for target in $$(go test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
			echo "fuzz $$pkg $$target"; \
			go test $$pkg -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) || exit 1; \
		done; \
	done

build:
	CGO_ENABLED=0 go build -trimpath -o $(BIN)/lagaam ./cmd/lagaam

# Lambda bootstrap binaries for template.yaml (provided.al2023 on arm64).
lambda:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags lambda.norpc -ldflags="-s -w" -o build/approvals-api/bootstrap ./cmd/approvals/api
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags lambda.norpc -ldflags="-s -w" -o build/approvals-decide/bootstrap ./cmd/approvals/decide

bench:
	go test -run '^$$' -bench . -benchmem ./...

# The whole flow against DynamoDB Local in Docker: no AWS account, no AWS bill.
DDB_IMAGE := amazon/dynamodb-local:2.6.1
e2e:
	@id=$$(docker run -d --rm -p 127.0.0.1:8000:8000 $(DDB_IMAGE)) || exit 1; \
	trap "docker stop $$id >/dev/null" EXIT; \
	for i in $$(seq 1 50); do curl -s -o /dev/null http://127.0.0.1:8000 && break; sleep 0.2; done; \
	CGO_ENABLED=1 go test -race -count=1 -tags e2e ./e2e/...
