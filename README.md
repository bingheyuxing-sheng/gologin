# 校园网认证 Go 版

这是校园网认证工具的 Go 单二进制版本，推荐用于 OPNsense/FreeBSD。编译后只需要一个可执行文件，不依赖 bash、GNU grep、GNU base64 等系统差异较大的工具。

## 文件

```text
go/
├── campus.go
├── go.mod
├── build-freebsd.sh
└── README.md
```

## 编译

在安装了 Go 的机器上执行：

```sh
go build -buildvcs=false -o gologin campus.go
```

为 OPNsense/FreeBSD amd64 交叉编译：

```sh
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w" -o gologin campus.go
```

也可以直接运行：

```sh
./build-freebsd.sh
```

## 部署到 OPNsense

```sh
chmod +x gologin
mkdir -p /root/campus_login
mv gologin /root/campus_login/gologin
ln -sf /root/campus_login/gologin /usr/local/bin/gologin
```

## 使用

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

`gologin login` 会读取同目录下的 `campus.conf`。如果还没有账号/密码，它会先进入交互式配置，保存后继续登录。

## 日志

Go 版会同时输出到终端和配置中的日志文件。当前目录是 `/root/campus_login`，或设置了 `CAMPUS_HOME=/root/campus_login` 时，默认日志位置是：

```text
/root/campus_login/campus.log
```

登录失败时重点查看：

```sh
gologin logpath
tail -f "$(gologin logpath)"
```

也可以在 `gologin init` 时把日志路径改到其他位置，例如：

```text
/usr/local/campus_login/campus.log
```

## 抓包排障

在 OPNsense 上可以直接让 Go 版启动 tcpdump 并执行一次登录：

```sh
gologin capture
```

运行后会在同目录生成：

```text
gologin-时间戳.pcap
gologin-时间戳.tcpdump.txt
gologin-时间戳.tcpdump.log
```

默认日志会隐藏 ticket、sessionId、MAC、NAS 等敏感参数，并省略大段 HTML。需要完整排障片段时：

```sh
env GOLOGIN_DEBUG=1 gologin login
env GOLOGIN_DEBUG=1 gologin capture
```

## 登录实现

Go 版根据 HAR 中的校园网登录链路实现：

- 获取 SSO 登录页
- 提取 `login-croypto` 和 `login-page-flowkey`
- 使用 AES-ECB-PKCS7 加密密码
- 提交 `/cas-sso/login`
- 跟随 CAS/OAuth 回调完成认证
