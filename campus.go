package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultPortalBase  = "http://172.16.254.21"
	defaultExternalURL = "http://123.123.123.123/"
	defaultCheckURL    = "http://www.baidu.com"
	defaultSSOLogout   = "https://sso.scetc.edu.cn/logout"
)

type Config struct {
	Username          string
	Password          string
	PortalBase        string
	ExternalURL       string
	CheckURL          string
	SSOLogoutURL      string
	HeartbeatInterval time.Duration
	LogFile           string
}

type App struct {
	dir      string
	confFile string
	pidFile  string
	logFile  string
	cfg      Config
	client   *http.Client
	noFollow *http.Client
}

func main() {
	app, err := NewApp()
	if err != nil {
		fatal(err)
	}

	cmd := "help"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	var runErr error
	switch cmd {
	case "init":
		runErr = app.Init()
	case "login":
		runErr = app.Login(os.Args[2:])
	case "check":
		runErr = app.Check()
	case "status":
		runErr = app.Status()
	case "heartbeat":
		runErr = app.Heartbeat()
	case "stop":
		runErr = app.StopHeartbeat()
	case "logout":
		runErr = app.Logout()
	case "logpath":
		fmt.Println(app.logFile)
	case "capture":
		runErr = app.CaptureLogin()
	case "-h", "--help", "help":
		printHelp()
	default:
		runErr = fmt.Errorf("未知命令: %s", cmd)
	}
	if runErr != nil {
		app.log("ERROR", "%v", runErr)
		os.Exit(1)
	}
}

func NewApp() (*App, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}
	dir := resolveCampusDir(exe)

	cfg := defaultConfig(dir)
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // campus SSO may use local certificates
		Proxy:           http.ProxyFromEnvironment,
	}
	app := &App{
		dir:      dir,
		confFile: filepath.Join(dir, "campus.conf"),
		pidFile:  filepath.Join(dir, ".heartbeat.pid"),
		logFile:  cfg.LogFile,
		cfg:      cfg,
		client: &http.Client{
			Timeout:   20 * time.Second,
			Jar:       jar,
			Transport: transport,
		},
		noFollow: &http.Client{
			Timeout:   20 * time.Second,
			Jar:       jar,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if err := app.LoadConfig(); err == nil {
		if app.cfg.LogFile != "" && !filepath.IsAbs(app.cfg.LogFile) {
			app.cfg.LogFile = filepath.Join(app.dir, app.cfg.LogFile)
		}
		app.logFile = app.cfg.LogFile
	}
	_ = app.ensureLogFile()
	return app, nil
}

func resolveCampusDir(exe string) string {
	if home := strings.TrimSpace(os.Getenv("CAMPUS_HOME")); home != "" {
		if abs, err := filepath.Abs(home); err == nil {
			return abs
		}
		return home
	}
	if cwd, err := os.Getwd(); err == nil {
		if fileExists(filepath.Join(cwd, "campus.conf")) || filepath.Base(cwd) == "campus_login" {
			return cwd
		}
	}
	return filepath.Dir(exe)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func defaultConfig(dir string) Config {
	return Config{
		PortalBase:        defaultPortalBase,
		ExternalURL:       defaultExternalURL,
		CheckURL:          defaultCheckURL,
		SSOLogoutURL:      defaultSSOLogout,
		HeartbeatInterval: 30 * time.Second,
		LogFile:           filepath.Join(dir, "campus.log"),
	}
}

func (a *App) LoadConfig() error {
	f, err := os.Open(a.confFile)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = cleanConfValue(strings.TrimSpace(val))
		switch key {
		case "CAMPUS_USERNAME":
			a.cfg.Username = val
		case "CAMPUS_PASSWORD":
			a.cfg.Password = val
		case "PORTAL_BASE":
			a.cfg.PortalBase = val
		case "EXTERNAL_URL":
			a.cfg.ExternalURL = val
		case "CHECK_URL":
			a.cfg.CheckURL = val
		case "SSO_LOGOUT_URL":
			a.cfg.SSOLogoutURL = val
		case "HEARTBEAT_INTERVAL":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				a.cfg.HeartbeatInterval = time.Duration(n) * time.Second
			}
		case "LOG_FILE":
			if val != "" {
				a.cfg.LogFile = val
			}
		}
	}
	return sc.Err()
}

func cleanConfValue(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "(") && strings.HasSuffix(v, ")") {
		v = strings.TrimSuffix(strings.TrimPrefix(v, "("), ")")
		v = strings.ReplaceAll(v, "'", "")
		v = strings.ReplaceAll(v, "\"", "")
		return strings.Join(strings.Fields(v), " ")
	}
	if len(v) >= 2 {
		q := v[0]
		if (q == '\'' || q == '"') && v[len(v)-1] == q {
			v = v[1 : len(v)-1]
		}
	}
	return v
}

func (a *App) SaveConfig() error {
	var b strings.Builder
	fmt.Fprintln(&b, "# gologin Go 版配置文件")
	fmt.Fprintf(&b, "CAMPUS_USERNAME='%s'\n", escapeConf(a.cfg.Username))
	fmt.Fprintf(&b, "CAMPUS_PASSWORD='%s'\n", escapeConf(a.cfg.Password))
	fmt.Fprintf(&b, "PORTAL_BASE='%s'\n", escapeConf(a.cfg.PortalBase))
	fmt.Fprintf(&b, "EXTERNAL_URL='%s'\n", escapeConf(a.cfg.ExternalURL))
	fmt.Fprintf(&b, "CHECK_URL='%s'\n", escapeConf(a.cfg.CheckURL))
	fmt.Fprintf(&b, "HEARTBEAT_INTERVAL=%d\n", int(a.cfg.HeartbeatInterval/time.Second))
	fmt.Fprintf(&b, "LOG_FILE='%s'\n", escapeConf(a.cfg.LogFile))
	return os.WriteFile(a.confFile, []byte(b.String()), 0600)
}

func escapeConf(s string) string {
	return strings.ReplaceAll(s, "'", "'\"'\"'")
}

func (a *App) Init() error {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("========================================")
	fmt.Println("  校园网认证 - Go 版配置")
	fmt.Println("========================================")

	a.cfg.Username = prompt(reader, "校园网账号", a.cfg.Username)
	a.cfg.Password = promptSecret(reader, "校园网密码", a.cfg.Password)
	a.cfg.PortalBase = prompt(reader, "Portal 地址", a.cfg.PortalBase)
	a.cfg.CheckURL = prompt(reader, "联网检测 URL", a.cfg.CheckURL)
	interval := prompt(reader, "心跳间隔秒数", strconv.Itoa(int(a.cfg.HeartbeatInterval/time.Second)))
	if n, err := strconv.Atoi(interval); err == nil && n > 0 {
		a.cfg.HeartbeatInterval = time.Duration(n) * time.Second
	}
	if err := a.SaveConfig(); err != nil {
		return err
	}
	a.log("INFO", "配置已保存到 %s", a.confFile)
	return nil
}

func prompt(r *bufio.Reader, label, def string) string {
	if def == "" {
		fmt.Printf("%s: ", label)
	} else {
		fmt.Printf("%s [%s]: ", label, def)
	}
	text, _ := r.ReadString('\n')
	text = strings.TrimSpace(text)
	if text == "" {
		return def
	}
	return text
}

func promptSecret(r *bufio.Reader, label, def string) string {
	fmt.Printf("%s", label)
	if def != "" {
		fmt.Print(" [保留原值]")
	}
	fmt.Print(": ")
	_ = runStty("-echo")
	text, _ := r.ReadString('\n')
	_ = runStty("echo")
	fmt.Println()
	text = strings.TrimSpace(text)
	if text == "" {
		return def
	}
	return text
}

func runStty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (a *App) Login(args []string) error {
	if err := a.ensureLoginConfig(args); err != nil {
		return err
	}

	fmt.Println("========================================")
	fmt.Println("  校园网登录 (Go)")
	fmt.Println("========================================")
	fmt.Printf("  账号: %s\n", a.cfg.Username)
	fmt.Printf("  密码: %s\n", strings.Repeat("*", len([]rune(a.cfg.Password))))
	fmt.Println("========================================")

	if a.CheckNetwork() {
		a.log("INFO", "网络已连通，无需认证")
		return a.StartHeartbeat()
	}

	if err := a.Authenticate(); err != nil {
		return err
	}
	time.Sleep(2 * time.Second)
	if !a.CheckNetwork() {
		return errors.New("认证流程已提交，但联网检测仍未通过")
	}
	a.log("INFO", "认证成功，网络已连通")
	return a.StartHeartbeat()
}

func (a *App) ensureLoginConfig(args []string) error {
	_ = a.LoadConfig()
	if len(args) >= 1 {
		a.cfg.Username = args[0]
	}
	if len(args) >= 2 {
		a.cfg.Password = args[1]
	}
	if a.cfg.Username != "" && a.cfg.Password != "" {
		return nil
	}
	a.log("INFO", "未配置账号密码，先进入交互式配置")
	if err := a.Init(); err != nil {
		return err
	}
	_ = a.LoadConfig()
	if a.cfg.Username == "" || a.cfg.Password == "" {
		return errors.New("账号密码仍为空，无法登录")
	}
	return nil
}

func (a *App) Authenticate() error {
	if loginURL := a.DetectCaptiveLoginURL(); loginURL != "" {
		a.log("INFO", "检测到校园网 SSO 登录入口: %s", safeShortURL(loginURL, 180))
		return a.LoginSSO(loginURL)
	}

	redirect, online, err := a.TriggerPortal()
	if err != nil {
		a.log("WARN", "触发 Portal 失败: %v", err)
	}
	if online {
		return nil
	}
	if redirect != "" {
		a.log("INFO", "Portal 重定向: %s", safeShortURL(redirect, 120))
		return a.LoginSSO(redirect)
	}
	a.log("INFO", "未拿到 Portal 重定向，尝试自助门户 OAuth 登录")
	return a.LoginSelfPortal()
}

func (a *App) DetectCaptiveLoginURL() string {
	resp, err := a.client.Get(a.cfg.CheckURL)
	if err != nil {
		a.log("WARN", "检测校园网 SSO 入口失败: %v", err)
		return ""
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	finalURL := resp.Request.URL.String()
	finalHost := resp.Request.URL.Hostname()
	checkHost := ""
	if u, err := url.Parse(a.cfg.CheckURL); err == nil {
		checkHost = u.Hostname()
	}
	if checkHost != "" && (finalHost == checkHost || strings.HasSuffix(finalHost, "."+checkHost)) {
		return ""
	}
	if strings.Contains(finalURL, "/login") && strings.Contains(finalURL, "service=") {
		return finalURL
	}
	if strings.Contains(finalHost, "sso.") {
		return finalURL
	}
	return ""
}

func (a *App) TriggerPortal() (redirect string, online bool, err error) {
	a.log("INFO", "触发 Portal: %s", a.cfg.ExternalURL)
	req, err := http.NewRequest(http.MethodGet, a.cfg.ExternalURL, nil)
	if err != nil {
		return "", false, err
	}
	resp, err := a.noFollow.Do(req)
	if err != nil {
		a.log("WARN", "Portal 触发请求失败: %v", err)
		if a.CheckNetwork() {
			return "", true, nil
		}
		return "", false, err
	}
	defer resp.Body.Close()
	a.log("INFO", "Portal 触发响应: HTTP %d", resp.StatusCode)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		a.log("INFO", "Portal Location: %s", safeShortURL(loc, 160))
		if loc != "" {
			return absolutize(a.cfg.PortalBase, loc), false, nil
		}
	}
	if a.CheckNetwork() {
		return "", true, nil
	}
	return "", false, nil
}

func (a *App) LoginSelfPortal() error {
	start := strings.TrimRight(a.cfg.PortalBase, "/") + "/oauth2/authorization/custom-self"
	a.log("INFO", "OAuth2 授权: %s", start)
	redir1, err := a.getRedirect(start)
	if err != nil {
		return fmt.Errorf("OAuth2 授权失败: %w", err)
	}
	redir1 = absolutize(a.cfg.PortalBase, redir1)
	a.log("INFO", "OAuth2 第一次重定向: %s", safeShortURL(redir1, 160))

	redir2, err := a.getRedirect(redir1)
	if err != nil {
		// Some deployments return the SSO login page directly here.
		a.log("WARN", "CAS 重定向未返回 302，尝试直接使用当前 URL: %v", err)
		return a.LoginSSO(redir1)
	}
	redir2 = absolutize(a.cfg.PortalBase, redir2)
	a.log("INFO", "OAuth2 第二次重定向: %s", safeShortURL(redir2, 160))
	return a.LoginSSO(redir2)
}

func (a *App) getRedirect(u string) (string, error) {
	resp, err := a.noFollow.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	a.log("INFO", "GET %s -> HTTP %d Location=%s", safeShortURL(u, 120), resp.StatusCode, safeShortURL(loc, 160))
	if loc == "" {
		return "", fmt.Errorf("HTTP %d 无 Location", resp.StatusCode)
	}
	return loc, nil
}

func (a *App) LoginSSO(ssoURL string) error {
	a.log("INFO", "获取 SSO 登录页: %s", safeShortURL(ssoURL, 180))
	resp, err := a.client.Get(ssoURL)
	if err != nil {
		return err
	}
	a.log("INFO", "SSO 登录页响应: HTTP %d final=%s", resp.StatusCode, safeShortURL(resp.Request.URL.String(), 180))
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	html := string(body)
	croypto := extractElement(html, "login-croypto")
	execution := extractElement(html, "login-page-flowkey")
	a.log("INFO", "SSO 参数: login-croypto_len=%d execution_len=%d", len(croypto), len(execution))
	if croypto == "" || execution == "" {
		a.log("ERROR", "SSO 页面片段: %s", short(stripHTML(html), 500))
		return errors.New("无法从 SSO 页面提取 login-croypto/login-page-flowkey")
	}

	encPass, err := encryptLoginPassword(a.cfg.Password, croypto)
	if err != nil {
		return err
	}

	form := url.Values{}
	form.Set("username", a.cfg.Username)
	form.Set("type", "UsernamePassword")
	form.Set("_eventId", "submit")
	form.Set("geolocation", "")
	form.Set("execution", execution)
	form.Set("captcha_code", "")
	form.Set("croypto", croypto)
	form.Set("password", encPass)
	form.Set("captcha_payload", "")
	form.Set("rememberMe", "true")

	a.log("INFO", "提交 SSO 登录...")
	req, err := http.NewRequest(http.MethodPost, ssoURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", ssoURL)
	if origin := originOf(ssoURL); origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err = a.noFollow.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	a.log("INFO", "登录响应: HTTP %d", resp.StatusCode)
	a.log("INFO", "登录响应 Location: %s", safeShortURL(resp.Header.Get("Location"), 180))

	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		bodyText := stripHTML(string(msg))
		a.log("ERROR", "登录失败响应片段: %s", short(bodyText, 800))
		return fmt.Errorf("登录未返回 302，HTTP %d: %s", resp.StatusCode, bodyText)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return errors.New("登录 302 响应缺少 Location")
	}
	loc = absolutize(ssoURL, loc)
	a.log("INFO", "跟随认证回调: %s", safeShortURL(loc, 120))
	finalResp, err := a.client.Get(loc)
	if err != nil {
		return err
	}
	callbackBody, _ := io.ReadAll(io.LimitReader(finalResp.Body, 8192))
	finalResp.Body.Close()
	a.log("INFO", "认证回调响应: HTTP %d final=%s", finalResp.StatusCode, safeShortURL(finalResp.Request.URL.String(), 180))
	bodyText := stripHTML(string(callbackBody))
	if bodyText != "" {
		a.debugf("认证回调响应片段: %s", short(bodyText, 1000))
	}
	if strings.Contains(finalResp.Request.URL.Path, "/portal/portal-main") {
		if err := a.CompletePortalMain(finalResp.Request.URL.String()); err != nil {
			a.log("WARN", "portal-main 完成认证失败: %v", err)
		}
	}
	if nextURL := extractHTMLRedirect(string(callbackBody)); nextURL != "" {
		nextURL = absolutize(finalResp.Request.URL.String(), nextURL)
		a.log("INFO", "跟随页面内跳转: %s", safeShortURL(nextURL, 180))
		nextResp, err := a.client.Get(nextURL)
		if err != nil {
			a.log("WARN", "页面内跳转失败: %v", err)
		} else {
			nextBody, _ := io.ReadAll(io.LimitReader(nextResp.Body, 8192))
			nextResp.Body.Close()
			a.log("INFO", "页面内跳转响应: HTTP %d final=%s", nextResp.StatusCode, safeShortURL(nextResp.Request.URL.String(), 180))
			nextText := stripHTML(string(nextBody))
			if nextText != "" {
				a.debugf("页面内跳转响应片段: %s", short(nextText, 1000))
			}
			if strings.Contains(nextResp.Request.URL.Path, "/portal/portal-main") {
				if err := a.CompletePortalMain(nextResp.Request.URL.String()); err != nil {
					a.log("WARN", "portal-main 完成认证失败: %v", err)
				}
			}
		}
	}
	return nil
}

func (a *App) CompletePortalMain(portalURL string) error {
	u, err := url.Parse(portalURL)
	if err != nil {
		return err
	}
	q := u.Query()
	sessionID := q.Get("sessionId")
	if sessionID == "" {
		return errors.New("portal-main URL 缺少 sessionId")
	}
	customPageID := q.Get("customPageId")
	if customPageID == "" {
		customPageID = "d464bab6634c453c8416e585bd099925"
	}
	timer := time.Now().UnixNano() / int64(time.Millisecond)
	ssoURL := strings.TrimRight(a.cfg.PortalBase, "/") + "/cas-sso/login?" +
		"flowSessionId=" + url.QueryEscape(sessionID) +
		"&customPageId=" + url.QueryEscape(customPageID) +
		"&preview=false&appType=normal&language=zh-CN&showIdentitySwitch=true" +
		"&timer=" + strconv.FormatInt(timer, 10)
	a.log("INFO", "portal-main sessionId=%s customPageId=%s", sessionID, customPageID)
	a.log("INFO", "提交 portal-main SSO: %s", safeShortURL(ssoURL, 180))
	return a.LoginSSO(ssoURL)
}

func encryptLoginPassword(password, keyB64 string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return "", fmt.Errorf("解码 login-croypto 失败: %w", err)
	}
	if len(key) != 16 && len(key) != 32 {
		return "", fmt.Errorf("不支持的 AES 密钥长度: %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	padded := pkcs7Pad([]byte(password), block.BlockSize())
	out := make([]byte, len(padded))
	encryptECB(out, padded, block)
	return base64.StdEncoding.EncodeToString(out), nil
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	pad := blockSize - len(src)%blockSize
	return append(src, bytes.Repeat([]byte{byte(pad)}, pad)...)
}

func encryptECB(dst, src []byte, block cipher.Block) {
	size := block.BlockSize()
	for len(src) > 0 {
		block.Encrypt(dst[:size], src[:size])
		src = src[size:]
		dst = dst[size:]
	}
}

func (a *App) CheckNetwork() bool {
	a.log("INFO", "联网检测: %s", a.cfg.CheckURL)
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Get(a.cfg.CheckURL)
	if err != nil {
		a.log("WARN", "联网检测请求失败: %v", err)
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	a.log("INFO", "联网检测响应: HTTP %d final=%s", resp.StatusCode, safeShortURL(resp.Request.URL.String(), 180))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	finalHost := resp.Request.URL.Hostname()
	checkHost := ""
	if u, err := url.Parse(a.cfg.CheckURL); err == nil {
		checkHost = u.Hostname()
	}
	ok := checkHost == "" || finalHost == checkHost || strings.HasSuffix(finalHost, "."+checkHost)
	if !ok {
		a.log("WARN", "联网检测最终主机不匹配: want=%s got=%s", checkHost, finalHost)
	}
	return ok
}

func (a *App) Check() error {
	if a.CheckNetwork() {
		a.log("INFO", "检测结果: 在线")
		return nil
	}
	a.log("WARN", "检测结果: 离线")
	return errors.New("网络不可用")
}

func (a *App) Status() error {
	if pid, ok := a.heartbeatPID(); ok {
		fmt.Printf("心跳守护: 运行中 (PID: %d)\n", pid)
	} else {
		fmt.Println("心跳守护: 未运行")
	}
	if a.CheckNetwork() {
		fmt.Println("网络状态: 在线")
	} else {
		fmt.Println("网络状态: 离线")
	}
	return nil
}

func (a *App) Heartbeat() error {
	_ = a.LoadConfig()
	if err := os.WriteFile(a.pidFile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
		return err
	}
	defer os.Remove(a.pidFile)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		a.log("INFO", "心跳守护退出")
		os.Remove(a.pidFile)
		os.Exit(0)
	}()

	a.log("INFO", "心跳守护启动，间隔 %s", a.cfg.HeartbeatInterval)
	for {
		if a.CheckNetwork() {
			a.log("INFO", "心跳: 网络正常")
		} else {
			a.log("WARN", "心跳: 网络异常，尝试重新登录")
			if err := a.Authenticate(); err != nil {
				a.log("ERROR", "重连失败: %v", err)
			} else {
				a.log("INFO", "重连流程完成")
			}
		}
		time.Sleep(a.cfg.HeartbeatInterval)
	}
}

func (a *App) StartHeartbeat() error {
	if pid, ok := a.heartbeatPID(); ok && processAlive(pid) {
		a.log("INFO", "心跳守护已在运行 (PID: %d)", pid)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "heartbeat")
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = os.WriteFile(a.pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
	a.log("INFO", "心跳守护已启动 (PID: %d)", cmd.Process.Pid)
	return cmd.Process.Release()
}

func (a *App) StopHeartbeat() error {
	pid, ok := a.heartbeatPID()
	if !ok {
		a.log("INFO", "心跳守护未运行")
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err == nil {
		_ = proc.Signal(syscall.SIGTERM)
	}
	_ = os.Remove(a.pidFile)
	a.log("INFO", "心跳守护已停止 (PID: %d)", pid)
	return nil
}

func (a *App) heartbeatPID() (int, bool) {
	b, err := os.ReadFile(a.pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid, err == nil && pid > 0
}

func processAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func (a *App) Logout() error {
	_ = a.StopHeartbeat()
	a.log("INFO", "执行 SSO/CAS/eportal 登出")
	closeResp(a.client.Get(a.cfg.SSOLogoutURL))
	closeResp(a.client.Get(strings.TrimRight(a.cfg.PortalBase, "/") + "/cas-sso/logout?service=" + url.QueryEscape(strings.TrimRight(a.cfg.PortalBase, "/")+"/portal/pc/offlineSuccess")))
	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(a.cfg.PortalBase, "/")+"/eportal/network/offline", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("isportal", "true")
	closeResp(a.client.Do(req))
	return nil
}

func (a *App) CaptureLogin() error {
	if err := a.ensureLoginConfig(nil); err != nil {
		return err
	}
	iface, err := defaultInterface()
	if err != nil {
		return err
	}
	ts := time.Now().Format("20060102-150405")
	pcapPath := filepath.Join(a.dir, "gologin-"+ts+".pcap")
	textPath := filepath.Join(a.dir, "gologin-"+ts+".tcpdump.txt")
	tcpdumpLog := filepath.Join(a.dir, "gologin-"+ts+".tcpdump.log")
	filter := "(host 1.1.1.3 or host 172.16.254.21 or port 80 or port 443)"

	a.log("INFO", "抓包接口: %s", iface)
	a.log("INFO", "抓包文件: %s", pcapPath)
	a.log("INFO", "抓包过滤: %s", filter)

	logFile, _ := os.OpenFile(tcpdumpLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if logFile != nil {
		defer logFile.Close()
	}

	cmd := exec.Command("tcpdump", "-U", "-i", iface, "-s0", "-n", "-w", pcapPath, filter)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动 tcpdump 失败: %w", err)
	}
	a.log("INFO", "tcpdump 已启动 PID=%d", cmd.Process.Pid)
	time.Sleep(1200 * time.Millisecond)

	loginErr := a.Login(nil)
	time.Sleep(4 * time.Second)

	_ = cmd.Process.Signal(syscall.SIGINT)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}

	a.log("INFO", "抓包结束: %s", pcapPath)
	if out, err := exec.Command("tcpdump", "-A", "-nn", "-r", pcapPath).CombinedOutput(); err == nil {
		_ = os.WriteFile(textPath, out, 0600)
		a.log("INFO", "抓包文本: %s", textPath)
	} else {
		a.log("WARN", "导出抓包文本失败: %v", err)
	}
	if loginErr != nil {
		return loginErr
	}
	return nil
}

func defaultInterface() (string, error) {
	if out, err := exec.Command("route", "-n", "get", "default").CombinedOutput(); err == nil {
		re := regexp.MustCompile(`(?m)interface:\s+(\S+)`)
		m := re.FindStringSubmatch(string(out))
		if len(m) >= 2 {
			return m[1], nil
		}
	}
	if out, err := exec.Command("ifconfig", "-l").CombinedOutput(); err == nil {
		for _, name := range strings.Fields(string(out)) {
			if strings.HasPrefix(name, "lo") || strings.HasPrefix(name, "pflog") || strings.HasPrefix(name, "pfsync") {
				continue
			}
			return name, nil
		}
	}
	return "", errors.New("无法确定默认网卡，请确认 route/ifconfig 可用")
}

func closeResp(resp *http.Response, err error) {
	if err != nil || resp == nil {
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func extractElement(html, id string) string {
	re := regexp.MustCompile(`(?s)<p\s+id=["']` + regexp.QuoteMeta(id) + `["'][^>]*>(.*?)</p>`)
	m := re.FindStringSubmatch(html)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func extractHTMLRedirect(html string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?is)location\.href\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?is)location\.replace\(\s*["']([^"']+)["']\s*\)`),
		regexp.MustCompile(`(?is)window\.location\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?is)<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["'][^"']*url=([^"']+)["']`),
	}
	for _, re := range patterns {
		m := re.FindStringSubmatch(html)
		if len(m) >= 2 {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func absolutize(base, loc string) string {
	u, err := url.Parse(loc)
	if err == nil && u.IsAbs() {
		return loc
	}
	b, err := url.Parse(base)
	if err != nil {
		return loc
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return b.ResolveReference(ref).String()
}

func stripHTML(s string) string {
	s = regexp.MustCompile(`(?s)<[^>]+>`).ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(s), " ")
}

func short(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func safeShortURL(raw string, n int) string {
	return short(safeURL(raw), n)
}

func safeURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	sensitive := map[string]bool{
		"ticket": true, "password": true, "croypto": true, "execution": true,
		"captcha_payload": true, "wlanuserip": true, "wlanacname": true,
		"mac": true, "nasip": true, "nasid": true, "nasportid": true,
		"port": true, "sessionid": true, "usermac": true, "userip": true,
	}
	q := u.Query()
	for key, vals := range q {
		lower := strings.ToLower(key)
		if sensitive[lower] {
			q.Set(key, "***")
			continue
		}
		if len(vals) > 0 && len(vals[0]) > 120 {
			q.Set(key, vals[0][:32]+"...")
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (a *App) log(level, format string, args ...any) {
	line := fmt.Sprintf("[%s] %s %s", time.Now().Format("2006-01-02 15:04:05"), level, fmt.Sprintf(format, args...))
	fmt.Fprintln(os.Stderr, line)
	if a.logFile != "" {
		_ = os.MkdirAll(filepath.Dir(a.logFile), 0755)
		if f, err := os.OpenFile(a.logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			fmt.Fprintln(f, line)
			f.Close()
		}
	}
}

func (a *App) debugf(format string, args ...any) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("GOLOGIN_DEBUG"))) {
	case "1", "true", "yes", "on":
		a.log("DEBUG", format, args...)
	}
}

func (a *App) ensureLogFile() error {
	if a.logFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(a.logFile), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(a.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return f.Close()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ERROR:", err)
	os.Exit(1)
}

func printHelp() {
	fmt.Println(`校园网认证 Go 版

用法:
  gologin init                 交互式配置
  gologin login [账号] [密码]   登录并启动心跳；未配置时先交互配置
  gologin check                检测网络
  gologin status               查看状态
  gologin heartbeat            前台心跳守护
  gologin stop                 停止心跳
  gologin logout               登出并停止心跳
  gologin logpath              打印日志文件路径
  gologin capture              抓包并执行一次登录
`)
}
