# Campus Network Auth (Go)

A single-binary campus network authentication tool built in Go. Recommended for OPNsense/FreeBSD deployments. Only one executable needed after compilation — no dependency on bash, GNU grep, GNU base64, or other tools that vary across systems.

## Files

```text
go/
├── campus.go
├── go.mod
├── build-freebsd.sh
└── README.md
```

## Build

On a machine with Go installed:

```sh
go build -buildvcs=false -o gologin campus.go
```

Cross-compile for OPNsense/FreeBSD amd64:

```sh
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin campus.go
```

Or simply run:

```sh
./build-freebsd.sh
```

## Deploy to OPNsense

```sh
chmod +x gologin
mkdir -p /root/campus_login
mv gologin /root/campus_login/gologin
ln -sf /root/campus_login/gologin /usr/local/bin/gologin
```

## Usage

```sh
gologin init
gologin login
gologin status
gologin check
gologin stop
gologin logout
gologin logpath
gologin capture
```

`gologin login` reads `campus.conf` from the same directory. If no account/password is configured, it enters interactive setup first, saves, and then proceeds with login.

## Logging

The Go version outputs to both terminal and the configured log file. When the working directory is `/root/campus_login`, or `CAMPUS_HOME=/root/campus_login` is set, the default log location is:

```text
/root/campus_login/campus.log
```

To inspect on login failure:

```sh
gologin logpath
tail -f "$(gologin logpath)"
```

You can also change the log path during `gologin init`, e.g.:

```text
/usr/local/campus_login/campus.log
```

## Packet Capture for Troubleshooting

On OPNsense, you can have the Go version start tcpdump and perform a login:

```sh
gologin capture
```

This generates the following files in the same directory:

```text
gologin-<timestamp>.pcap
gologin-<timestamp>.tcpdump.txt
gologin-<timestamp>.tcpdump.log
```

Sensitive parameters such as ticket, sessionId, MAC, and NAS are hidden by default, and large HTML blocks are truncated. For full troubleshooting output:

```sh
env GOLOGIN_DEBUG=1 gologin login
env GOLOGIN_DEBUG=1 gologin capture
```

## Login Flow

The Go version implements the campus network login flow based on HAR captures:

- Fetch SSO login page
- Extract `login-croypto` and `login-page-flowkey`
- Encrypt password using AES-ECB-PKCS7
- Submit to `/cas-sso/login`
- Follow CAS/OAuth callbacks to complete authentication
