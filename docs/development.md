# Development

```sh
make build  # compile
make test   # go test -race
make fmt    # gofumpt and goimports
make lint   # golangci-lint, which runs go vet and staticcheck among others
make vuln   # govulncheck
make ci     # all of the above except fmt
```

`.tool-versions` pins golangci-lint, which `mise install` provides.

`make test` includes [Hegel](https://pkg.go.dev/hegel.dev/go/hegel) property tests, in the `*_property_test.go` files. Its engine is embedded in the Go module for Linux and Apple silicon. With `CI` set they use a fixed seed. Otherwise each run tries new inputs and saves any failure in `.hegel/`.
