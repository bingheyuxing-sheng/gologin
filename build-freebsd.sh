#!/bin/sh
set -eu

GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin campus.go
echo "built: gologin"
