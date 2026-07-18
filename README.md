# Campus Network Auth (Go)

A single-binary campus network authentication tool built in Go. It logs in to
the campus network, starts a background heartbeat monitor, re-authenticates
when external network access fails, and sends email when interface IPv4
addresses change.

## Background

This project targets the **RG-SAM+ Security Accounting Management System**
(`RG-SAM+ 安全计费管理系统`) login flow commonly used by campus network
portals. These networks usually require a browser-based portal login before
servers can reach the public Internet. That workflow is manageable on a
laptop, but it becomes unreliable on always-on machines such as routers, lab
servers, NAS hosts, and OPNsense gateways: after a session expires or the
uplink changes, the machine may stay offline until someone logs in manually
again.

`gologin` packages that workflow into one Go binary. It is designed to run
without shell-script dependencies, handle the SSO/CAS/eportal redirects seen
in the campus portal, keep a small heartbeat process in the background, and
recover automatically when connectivity is lost.

The tool is intended for personal or lab use on networks where the user already
has valid campus credentials. Do not commit real accounts, passwords,
authorization codes, packet captures, or runtime logs to this repository.

## Files

```text
go/
|-- campus.go
|-- campus.example.conf
|-- go.mod
`-- README.md
```

`campus.conf` is the real local configuration file. It is ignored by git and
should stay on the target machine.

## Build

Build for the current machine:

```sh
go build -buildvcs=false -o gologin campus.go
```

Check the target architecture on OPNsense:

```sh
uname -m
```

Cross-compile for OPNsense 25.7 / FreeBSD 14.x `amd64`:

```sh
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin-freebsd-amd64 campus.go
```

Cross-compile for OPNsense 25.7 / FreeBSD 14.x `arm64`:

```sh
GOOS=freebsd GOARCH=arm64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin-freebsd-arm64 campus.go
```

Cross-compile for FreeBSD `armv7`:

```sh
GOOS=freebsd GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin-freebsd-armv7 campus.go
```

## Configuration

Create a local config:

```sh
cp campus.example.conf campus.conf
```

Then run:

```sh
./gologin init
```

or directly:

```sh
./gologin login
```

If `campus.conf` is missing or incomplete, `gologin login` enters interactive
setup and asks for:

- one or more campus accounts and their independent passwords
- recipient email
- sender email authorization code when recipient email is configured and
  `SMTP_PASSWORD` is empty

The account pool is stored as a single-line JSON array:

```text
CAMPUS_ACCOUNT_POOL='[{"username":"account1","password":"password1"},{"username":"account2","password":"password2"}]'
```

Malformed JSON causes an immediate error that includes a correct example. The
account passwords remain only in the local `campus.conf`; they are not built
into the program.

The real `campus.conf` is written with `0600` permissions and ignored by git.
Keep it only on the target machine.

163 mail defaults are included:

```text
SMTP_HOST='smtp.163.com'
SMTP_PORT=465
SMTP_USERNAME='bingheyuxing@163.com'
MAIL_FROM='bingheyuxing@163.com'
```

Fill `SMTP_PASSWORD` only in the local `campus.conf` when email notifications
are enabled. Fill `MAIL_TO` with the recipient email address, or leave it empty
to disable notification email.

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

`gologin login` reads `campus.conf`, logs in if needed, waits until external
network access is available, starts the background heartbeat monitor, and then
returns to the shell.

The heartbeat monitor:

- sends one startup email with all non-loopback interface IPv4 addresses
- checks external network access every `HEARTBEAT_INTERVAL` seconds
- retries the current account up to three times, waiting five seconds after
  each failure, then rotates through the remaining accounts
- sends email after successful re-authentication
- sends an account-switch recovery email only when background re-authentication
  succeeds with a different account
- sends email when any interface IPv4 snapshot changes

Foreground `gologin login` uses the same three-attempt limit for each account,
but sends no switch email. It exits with an error after one complete pool pass.
The background monitor also exits after one complete pool pass fails. Rotation
position is kept only in memory, so a new program start begins with the first
configured account.

Default heartbeat interval is 300 seconds.

Stop the background monitor:

```sh
gologin stop
```

Check status:

```sh
gologin status
```

## Logging

The Go version outputs to both terminal and the configured log file. When the
working directory is `/root/campus_login`, or `CAMPUS_HOME=/root/campus_login`
is set, the default log location is:

```text
/root/campus_login/campus.log
```

Inspect logs:

```sh
gologin logpath
tail -f "$(gologin logpath)"
```

## Packet Capture for Troubleshooting

You can start tcpdump and perform a login:

```sh
gologin capture
```

This generates files in the same directory:

```text
gologin-<timestamp>.pcap
gologin-<timestamp>.tcpdump.txt
gologin-<timestamp>.tcpdump.log
```

Sensitive parameters such as ticket, sessionId, MAC, and NAS are hidden by
default, and large HTML blocks are truncated. For full troubleshooting output:

```sh
env GOLOGIN_DEBUG=1 gologin login
env GOLOGIN_DEBUG=1 gologin capture
```

## Login Flow

The Go version implements these campus network login paths:

- SSO page with `login-croypto` and `login-page-flowkey`
- CAS/OAuth callbacks that continue into `/portal/portal-main`
- SSO pages that redirect with JavaScript to `/eportal/index.jsp`
- direct eportal login through `/eportal/InterFace.do?method=login`
