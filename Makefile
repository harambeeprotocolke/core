.PHONY: build vet test stress fmt tidy clean

build:
	go build ./...

vet:
	go vet ./...

test:
	go test ./... -count=1

stress:
	cd stress && go build -o ../hb-stress .

fmt:
	gofmt -l -w .

tidy:
	go mod tidy

clean:
	rm -rf build hb-stress
