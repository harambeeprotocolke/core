.PHONY: build vet test fmt tidy clean

build:
	go build ./...

vet:
	go vet ./...

test:
	go test ./... -count=1

fmt:
	gofmt -l -w .

tidy:
	go mod tidy

clean:
	rm -rf build
