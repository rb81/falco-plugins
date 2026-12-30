// The registry is not a Go module: its Go test files import falco/internal
// packages and only compile when tests/run.sh copies them into a falco
// checkout. This file exists as a module boundary marker so that Go commands
// run from the falco repository (build, vet, test ./...) skip this directory
// when the registry is checked out inside the falco workspace in CI.
module falco-plugins

go 1.26.0
