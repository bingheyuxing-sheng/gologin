package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/smtp"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultPortalBase        = "http://172.16.254.21"
	defaultExternalURL       = "http://123.123.123.123/"
	defaultCheckURL          = "http://www.baidu.com"
	defaultSSOLogout         = "https://sso.scetc.edu.cn/logout"
	defaultSMTPHost          = "smtp.163.com"
	defaultSMTPPort          = 465
	defaultSenderEmail       = "bingheyuxing@163.com"
	accountMaxAttempts       = 3
	accountRetryDelay        = 5 * time.Second
	heartbeatAccountIndexEnv = "GOLOGIN_ACCOUNT_INDEX"
)

const accountPoolConfigExample = `CAMPUS_ACCOUNT_POOL='[{"username":"account1","password":"password1"},{"username":"account2","password":"password2"}]'`

type CampusAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Config struct {
	Accounts          []CampusAccount
	Username          string
	Password          string
	PortalBase        string
	ExternalURL       string
	CheckURL          string
	SSOLogoutURL      string
	HeartbeatInterval time.Duration
	LogFile           string
	SMTPHost          string
	SMTPPort          int
	SMTPUsername      string
	SMTPPassword      string
	MailFrom          string
	MailTo            string
}

type App struct {
	dir                 string
	confFile            string
	pidFile             string
	logFile             string
	cfg                 Config
	currentAccountIndex int
	client              *http.Client
	noFollow            *http.Client
}

type AccountLoginResult struct {
	AccountIndex int
	Attempts     int
	SwitchedFrom string
}

type InterfaceIP struct {
	Name string
	IP   string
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
	case "logout", "logiut":
		runErr = app.Logout()
	case "logpath":
		fmt.Println(app.logFile)
	case "capture":
		runErr = app.CaptureLogin()
	case "-h", "--help", "help":
		printHelp()
	default:
		runErr = fmt.Errorf("unknown command: %s", cmd)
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
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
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
		HeartbeatInterval: 5 * time.Minute,
		LogFile:           filepath.Join(dir, "campus.log"),
		SMTPHost:          defaultSMTPHost,
		SMTPPort:          defaultSMTPPort,
		SMTPUsername:      defaultSenderEmail,
		MailFrom:          defaultSenderEmail,
	}
}

func (a *App) LoadConfig() error {
	f, err := os.Open(a.confFile)
	if err != nil {
		return err
	}
	defer f.Close()

	a.cfg.Accounts = nil
	a.cfg.Username = ""
	a.cfg.Password = ""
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
		case "CAMPUS_ACCOUNT_POOL":
			accounts, err := parseAccountPool(val)
			if err != nil {
				return err
			}
			a.cfg.Accounts = accounts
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
		case "SMTP_HOST":
			if val != "" {
				a.cfg.SMTPHost = val
			}
		case "SMTP_PORT":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				a.cfg.SMTPPort = n
			}
		case "SMTP_USERNAME":
			if val != "" {
				a.cfg.SMTPUsername = val
			}
		case "SMTP_PASSWORD":
			if val != "" {
				a.cfg.SMTPPassword = val
			}
		case "MAIL_FROM":
			if val != "" {
				a.cfg.MailFrom = val
			}
		case "MAIL_TO":
			a.cfg.MailTo = val
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(a.cfg.Accounts) == 0 {
		a.currentAccountIndex = -1
		return nil
	}
	return a.activateAccount(0)
}

func parseAccountPool(raw string) ([]CampusAccount, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return []CampusAccount{}, nil
	}

	var accounts []CampusAccount
	if err := json.Unmarshal([]byte(raw), &accounts); err != nil {
		return nil, invalidAccountPoolError(err.Error())
	}
	if accounts == nil {
		return nil, invalidAccountPoolError("value must be a JSON array")
	}
	for i, account := range accounts {
		if strings.TrimSpace(account.Username) == "" {
			return nil, invalidAccountPoolError(fmt.Sprintf("account %d has an empty username", i+1))
		}
		if account.Password == "" {
			return nil, invalidAccountPoolError(fmt.Sprintf("account %d has an empty password", i+1))
		}
		accounts[i].Username = strings.TrimSpace(account.Username)
	}
	return accounts, nil
}

func invalidAccountPoolError(detail string) error {
	return fmt.Errorf("invalid CAMPUS_ACCOUNT_POOL: %s; correct example: %s", detail, accountPoolConfigExample)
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
	poolJSON, err := marshalAccountPool(a.cfg.Accounts)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# gologin configuration file")
	fmt.Fprintf(&b, "CAMPUS_ACCOUNT_POOL='%s'\n", poolJSON)
	fmt.Fprintf(&b, "PORTAL_BASE='%s'\n", escapeConf(a.cfg.PortalBase))
	fmt.Fprintf(&b, "EXTERNAL_URL='%s'\n", escapeConf(a.cfg.ExternalURL))
	fmt.Fprintf(&b, "CHECK_URL='%s'\n", escapeConf(a.cfg.CheckURL))
	fmt.Fprintf(&b, "SSO_LOGOUT_URL='%s'\n", escapeConf(a.cfg.SSOLogoutURL))
	fmt.Fprintf(&b, "HEARTBEAT_INTERVAL=%d\n", int(a.cfg.HeartbeatInterval/time.Second))
	fmt.Fprintf(&b, "LOG_FILE='%s'\n", escapeConf(a.cfg.LogFile))
	fmt.Fprintf(&b, "SMTP_HOST='%s'\n", escapeConf(a.cfg.SMTPHost))
	fmt.Fprintf(&b, "SMTP_PORT=%d\n", a.cfg.SMTPPort)
	fmt.Fprintf(&b, "SMTP_USERNAME='%s'\n", escapeConf(a.cfg.SMTPUsername))
	fmt.Fprintf(&b, "SMTP_PASSWORD='%s'\n", escapeConf(a.cfg.SMTPPassword))
	fmt.Fprintf(&b, "MAIL_FROM='%s'\n", escapeConf(a.cfg.MailFrom))
	fmt.Fprintf(&b, "MAIL_TO='%s'\n", escapeConf(a.cfg.MailTo))
	return os.WriteFile(a.confFile, []byte(b.String()), 0600)
}

func marshalAccountPool(accounts []CampusAccount) (string, error) {
	if accounts == nil {
		accounts = []CampusAccount{}
	}
	b, err := json.Marshal(accounts)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(b), "'", `\u0027`), nil
}

func escapeConf(s string) string {
	return strings.ReplaceAll(s, "'", "'\"'\"'")
}

func (a *App) Init() error {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("========================================")
	fmt.Println("  Campus Network Auth - Go Configuration")
	fmt.Println("========================================")

	if err := a.configureAccountPool(reader); err != nil {
		return err
	}
	a.cfg.MailTo = prompt(reader, "Recipient email", a.cfg.MailTo)
	if strings.TrimSpace(a.cfg.MailTo) != "" && strings.TrimSpace(a.cfg.SMTPPassword) == "" {
		a.cfg.SMTPPassword = promptSecret(reader, "Sender email authorization code (SMTP_PASSWORD)", a.cfg.SMTPPassword)
	}
	a.cfg.PortalBase = prompt(reader, "Portal URL", a.cfg.PortalBase)
	a.cfg.CheckURL = prompt(reader, "Connectivity check URL", a.cfg.CheckURL)
	interval := prompt(reader, "Heartbeat interval (seconds)", strconv.Itoa(int(a.cfg.HeartbeatInterval/time.Second)))
	if n, err := strconv.Atoi(interval); err == nil && n > 0 {
		a.cfg.HeartbeatInterval = time.Duration(n) * time.Second
	}
	if err := a.SaveConfig(); err != nil {
		return err
	}
	a.log("INFO", "Configuration saved to %s", a.confFile)
	return nil
}

func (a *App) configureAccountPool(reader *bufio.Reader) error {
	existing := append([]CampusAccount(nil), a.cfg.Accounts...)
	accounts := make([]CampusAccount, 0, len(existing))
	for i := 0; ; i++ {
		var defaultUsername, defaultPassword string
		if i < len(existing) {
			defaultUsername = existing[i].Username
			defaultPassword = existing[i].Password
		}

		username := ""
		for username == "" {
			username = strings.TrimSpace(prompt(reader, fmt.Sprintf("Campus account #%d", i+1), defaultUsername))
			if username == "" {
				fmt.Println("Campus account cannot be empty.")
			}
		}

		password := ""
		for password == "" {
			password = promptSecret(reader, fmt.Sprintf("Campus password #%d", i+1), defaultPassword)
			if password == "" {
				fmt.Println("Campus password cannot be empty.")
			}
		}
		accounts = append(accounts, CampusAccount{Username: username, Password: password})

		moreExisting := i+1 < len(existing)
		if !promptYesNo(reader, "Add another campus account", moreExisting) {
			break
		}
	}

	a.cfg.Accounts = accounts
	return a.activateAccount(0)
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
		fmt.Print(" [keep current]")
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

func promptYesNo(r *bufio.Reader, label string, def bool) bool {
	for {
		if def {
			fmt.Printf("%s [Y/n]: ", label)
		} else {
			fmt.Printf("%s [y/N]: ", label)
		}
		text, _ := r.ReadString('\n')
		text = strings.ToLower(strings.TrimSpace(text))
		if text == "" {
			return def
		}
		switch text {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		default:
			fmt.Println("Please answer y or n.")
		}
	}
}

func (a *App) activateAccount(index int) error {
	if len(a.cfg.Accounts) == 0 {
		a.currentAccountIndex = -1
		a.cfg.Username = ""
		a.cfg.Password = ""
		return errors.New("campus account pool is empty")
	}
	if index < 0 || index >= len(a.cfg.Accounts) {
		return fmt.Errorf("campus account index %d is out of range", index)
	}
	account := a.cfg.Accounts[index]
	a.currentAccountIndex = index
	a.cfg.Username = account.Username
	a.cfg.Password = account.Password
	return nil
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
	fmt.Println("  Campus Network Login (Go)")
	fmt.Println("========================================")
	fmt.Printf("  Account pool: %d accounts\n", len(a.cfg.Accounts))
	fmt.Println("========================================")

	if a.CheckNetwork() {
		a.log("INFO", "Network already connected, no auth needed")
		return a.StartHeartbeat()
	}

	result, err := a.authenticateAccountPool(a.currentAccountIndex, false)
	if err != nil {
		return err
	}
	a.log("INFO", "Auth successful with account %s after %d attempt(s), network is connected", a.cfg.Username, result.Attempts)
	return a.StartHeartbeat()
}

func (a *App) ensureLoginConfig(args []string) error {
	if len(args) > 0 {
		return errors.New("login no longer accepts username/password arguments; configure CAMPUS_ACCOUNT_POOL in campus.conf")
	}
	configMissing := false
	if err := a.LoadConfig(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			configMissing = true
		} else {
			return err
		}
	}
	if !configMissing && len(a.cfg.Accounts) > 0 {
		return nil
	}
	a.log("INFO", "Login configuration is incomplete, entering interactive setup")
	if err := a.Init(); err != nil {
		return err
	}
	if err := a.LoadConfig(); err != nil {
		return err
	}
	if len(a.cfg.Accounts) == 0 {
		return fmt.Errorf("campus account pool is still empty; correct example: %s", accountPoolConfigExample)
	}
	if a.cfg.MailTo == "" {
		a.log("WARN", "recipient email is empty; notification email will be disabled")
	}
	return nil
}

func (a *App) authenticateAccountPool(startIndex int, cleanupOnSwitch bool) (AccountLoginResult, error) {
	result := AccountLoginResult{AccountIndex: -1}
	if len(a.cfg.Accounts) == 0 {
		return result, fmt.Errorf("campus account pool is empty; correct example: %s", accountPoolConfigExample)
	}
	if startIndex < 0 || startIndex >= len(a.cfg.Accounts) {
		startIndex = 0
	}

	var lastErr error
	previousFailedAccount := ""
	for offset := 0; offset < len(a.cfg.Accounts); offset++ {
		accountIndex := (startIndex + offset) % len(a.cfg.Accounts)
		account := a.cfg.Accounts[accountIndex]
		if offset > 0 && cleanupOnSwitch {
			a.cleanupBeforeAccountSwitch(previousFailedAccount, account.Username)
		}
		if err := a.activateAccount(accountIndex); err != nil {
			return result, err
		}

		for attempt := 1; attempt <= accountMaxAttempts; attempt++ {
			result.Attempts++
			if err := a.resetLoginSession(); err != nil {
				return result, err
			}
			a.log("INFO", "Login attempt for account %s (%d/%d)", account.Username, attempt, accountMaxAttempts)

			attemptErr := a.Authenticate()
			if attemptErr == nil {
				time.Sleep(2 * time.Second)
				if a.CheckNetwork() {
					result.AccountIndex = accountIndex
					if offset > 0 {
						result.SwitchedFrom = previousFailedAccount
					}
					return result, nil
				}
				attemptErr = errors.New("auth flow submitted but connectivity check still failed")
			}

			lastErr = attemptErr
			a.log("WARN", "Login attempt failed for account %s (%d/%d): %v", account.Username, attempt, accountMaxAttempts, attemptErr)
			a.log("INFO", "Waiting %s before the next login attempt", accountRetryDelay)
			time.Sleep(accountRetryDelay)
		}
		previousFailedAccount = account.Username
		if offset+1 < len(a.cfg.Accounts) {
			nextIndex := (accountIndex + 1) % len(a.cfg.Accounts)
			a.log("WARN", "Account %s failed %d times; switching to account %s", account.Username, accountMaxAttempts, a.cfg.Accounts[nextIndex].Username)
		}
	}

	return result, fmt.Errorf("all %d campus accounts failed; last error: %w", len(a.cfg.Accounts), lastErr)
}

func (a *App) resetLoginSession() error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	a.client.Jar = jar
	a.noFollow.Jar = jar
	return nil
}

func (a *App) cleanupBeforeAccountSwitch(fromAccount, toAccount string) {
	a.log("INFO", "Cleaning up portal session before switching from account %s to account %s", fromAccount, toAccount)
	if err := a.LogoutEPortal(); err != nil {
		a.log("WARN", "Portal cleanup failed before account switch; continuing: %v", err)
		return
	}
	a.log("INFO", "Portal cleanup completed before account switch")
}

func (a *App) Authenticate() error {
	if loginURL := a.DetectCaptiveLoginURL(); loginURL != "" {
		a.log("INFO", "Detected campus login entry: %s", safeShortURL(loginURL, 180))
		return a.LoginEntry(loginURL)
	}

	redirect, online, err := a.TriggerPortal()
	if err != nil {
		a.log("WARN", "Trigger Portal failed: %v", err)
	}
	if online {
		return nil
	}
	if redirect != "" {
		a.log("INFO", "Portal redirect: %s", safeShortURL(redirect, 120))
		return a.LoginEntry(redirect)
	}
	a.log("INFO", "No Portal redirect received, trying self-service OAuth login")
	return a.LoginSelfPortal()
}

func (a *App) DetectCaptiveLoginURL() string {
	resp, err := a.client.Get(a.cfg.CheckURL)
	if err != nil {
		a.log("WARN", "Detect campus SSO entry failed: %v", err)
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
	if isEPortalIndexURL(finalURL) {
		return finalURL
	}
	if isPortalMainURL(finalURL) {
		return finalURL
	}
	if strings.Contains(finalHost, "sso.") {
		return finalURL
	}
	return ""
}

func (a *App) TriggerPortal() (redirect string, online bool, err error) {
	a.log("INFO", "Trigger Portal: %s", a.cfg.ExternalURL)
	req, err := http.NewRequest(http.MethodGet, a.cfg.ExternalURL, nil)
	if err != nil {
		return "", false, err
	}
	resp, err := a.noFollow.Do(req)
	if err != nil {
		a.log("WARN", "Portal trigger request failed: %v", err)
		if a.CheckNetwork() {
			return "", true, nil
		}
		return "", false, err
	}
	defer resp.Body.Close()
	a.log("INFO", "Portal trigger response: HTTP %d", resp.StatusCode)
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
	a.log("INFO", "OAuth2 authorization: %s", start)
	redir1, err := a.getRedirect(start)
	if err != nil {
		return fmt.Errorf("OAuth2 authorization failed: %w", err)
	}
	redir1 = absolutize(a.cfg.PortalBase, redir1)
	a.log("INFO", "OAuth2 first redirect: %s", safeShortURL(redir1, 160))

	redir2, err := a.getRedirect(redir1)
	if err != nil {
		// Some deployments return the SSO login page directly here.
		a.log("WARN", "CAS redirect did not return 302, trying current URL directly: %v", err)
		return a.LoginEntry(redir1)
	}
	redir2 = absolutize(a.cfg.PortalBase, redir2)
	a.log("INFO", "OAuth2 second redirect: %s", safeShortURL(redir2, 160))
	return a.LoginEntry(redir2)
}

func (a *App) LoginEntry(entryURL string) error {
	if entryURL == "" {
		return errors.New("login entry URL is empty")
	}
	if isEPortalIndexURL(entryURL) {
		return a.LoginEPortal(entryURL)
	}
	if isPortalMainURL(entryURL) {
		return a.CompletePortalMain(entryURL)
	}
	return a.LoginSSO(entryURL)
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
		return "", fmt.Errorf("HTTP %d no Location", resp.StatusCode)
	}
	return loc, nil
}

func (a *App) LoginSSO(ssoURL string) error {
	a.log("INFO", "Fetching SSO login page: %s", safeShortURL(ssoURL, 180))
	resp, err := a.client.Get(ssoURL)
	if err != nil {
		return err
	}
	a.log("INFO", "SSO login page response: HTTP %d final=%s", resp.StatusCode, safeShortURL(resp.Request.URL.String(), 180))
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	html := string(body)
	croypto := extractElement(html, "login-croypto")
	execution := extractElement(html, "login-page-flowkey")
	a.log("INFO", "SSO params: login-croypto_len=%d execution_len=%d", len(croypto), len(execution))
	if croypto == "" || execution == "" {
		if nextURL := extractHTMLRedirect(html); nextURL != "" {
			nextURL = absolutize(resp.Request.URL.String(), nextURL)
			if nextURL == resp.Request.URL.String() {
				a.log("ERROR", "SSO page redirected to itself without login form")
				return errors.New("SSO page redirected to itself without login-croypto/login-page-flowkey")
			}
			a.log("INFO", "SSO page returned in-page redirect: %s", safeShortURL(nextURL, 180))
			return a.LoginEntry(nextURL)
		}
		a.log("ERROR", "SSO page fragment: %s", short(stripHTML(html), 500))
		return errors.New("cannot extract login-croypto/login-page-flowkey from SSO page")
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

	a.log("INFO", "Submitting SSO login...")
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
	a.log("INFO", "Login response: HTTP %d", resp.StatusCode)
	a.log("INFO", "Login response Location: %s", safeShortURL(resp.Header.Get("Location"), 180))

	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
		bodyText := summarizeLoginFailure(string(msg))
		a.log("ERROR", "Login failed response fragment: %s", short(bodyText, 800))
		return fmt.Errorf("login did not return 302, HTTP %d: %s", resp.StatusCode, bodyText)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return errors.New("login 302 response missing Location")
	}
	loc = absolutize(ssoURL, loc)
	a.log("INFO", "Following auth callback: %s", safeShortURL(loc, 120))
	finalResp, err := a.client.Get(loc)
	if err != nil {
		return err
	}
	callbackBody, _ := io.ReadAll(io.LimitReader(finalResp.Body, 8192))
	finalResp.Body.Close()
	a.log("INFO", "Auth callback response: HTTP %d final=%s", finalResp.StatusCode, safeShortURL(finalResp.Request.URL.String(), 180))
	bodyText := stripHTML(string(callbackBody))
	if bodyText != "" {
		a.debugf("Auth callback response fragment: %s", short(bodyText, 1000))
	}
	if strings.Contains(finalResp.Request.URL.Path, "/portal/portal-main") {
		if err := a.CompletePortalMain(finalResp.Request.URL.String()); err != nil {
			a.log("WARN", "portal-main complete auth failed: %v", err)
		}
	}
	if nextURL := extractHTMLRedirect(string(callbackBody)); nextURL != "" {
		nextURL = absolutize(finalResp.Request.URL.String(), nextURL)
		a.log("INFO", "Following in-page redirect: %s", safeShortURL(nextURL, 180))
		if isEPortalIndexURL(nextURL) || isPortalMainURL(nextURL) {
			if err := a.LoginEntry(nextURL); err != nil {
				a.log("WARN", "In-page redirect login continuation failed: %v", err)
			}
		} else {
			nextResp, err := a.client.Get(nextURL)
			if err != nil {
				a.log("WARN", "In-page redirect failed: %v", err)
			} else {
				nextBody, _ := io.ReadAll(io.LimitReader(nextResp.Body, 8192))
				nextResp.Body.Close()
				a.log("INFO", "In-page redirect response: HTTP %d final=%s", nextResp.StatusCode, safeShortURL(nextResp.Request.URL.String(), 180))
				nextText := stripHTML(string(nextBody))
				if nextText != "" {
					a.debugf("In-page redirect response fragment: %s", short(nextText, 1000))
				}
				if isEPortalIndexURL(nextResp.Request.URL.String()) || isPortalMainURL(nextResp.Request.URL.String()) {
					if err := a.LoginEntry(nextResp.Request.URL.String()); err != nil {
						a.log("WARN", "In-page redirect login continuation failed: %v", err)
					}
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
		return errors.New("portal-main URL is missing sessionId")
	}
	customPageID := q.Get("customPageId")
	if customPageID == "" {
		customPageID = "d464bab6634c453c8416e585bd099925"
	}
	timer := time.Now().UnixNano() / int64(time.Millisecond)
	ssoURL := strings.TrimRight(a.cfg.PortalBase, "/") + "/cas-sso/login?" +
		"flowSessionId=" + url.QueryEscape(sessionID) +
		"&customPageId=" + url.QueryEscape(customPageID) +
		"&preview=false&appType=normal&language=en-US&showIdentitySwitch=true" +
		"&timer=" + strconv.FormatInt(timer, 10)
	a.log("INFO", "portal-main sessionId=%s customPageId=%s", sessionID, customPageID)
	a.log("INFO", "Submitting portal-main SSO: %s", safeShortURL(ssoURL, 180))
	return a.LoginSSO(ssoURL)
}

func (a *App) LoginEPortal(eportalURL string) error {
	a.log("INFO", "Fetching eportal page: %s", safeShortURL(eportalURL, 180))
	resp, err := a.client.Get(eportalURL)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	finalURL := resp.Request.URL.String()
	html := string(body)
	a.log("INFO", "eportal page response: HTTP %d final=%s", resp.StatusCode, safeShortURL(finalURL, 180))
	if text := stripHTML(html); text != "" {
		a.debugf("eportal page fragment: %s", short(text, 1000))
	}

	if isPortalMainURL(finalURL) {
		if err := a.CompletePortalMain(finalURL); err != nil {
			a.log("WARN", "portal-main SSO failed, trying eportal direct login fallback: %v", err)
			return a.SubmitEPortalLogin(eportalURL, finalURL, html)
		}
		return nil
	}
	if nextURL := extractHTMLRedirect(html); nextURL != "" {
		nextURL = absolutize(finalURL, nextURL)
		if nextURL != finalURL {
			a.log("INFO", "eportal page returned in-page redirect: %s", safeShortURL(nextURL, 180))
			return a.LoginEntry(nextURL)
		}
	}

	return a.SubmitEPortalLogin(eportalURL, finalURL, html)
}

func (a *App) SubmitEPortalLogin(eportalURL, finalURL, htmlBody string) error {
	u, err := url.Parse(finalURL)
	if err != nil {
		return err
	}
	original, originalErr := url.Parse(eportalURL)
	queryString := ""
	if originalErr == nil && isEPortalIndexURL(eportalURL) && original.RawQuery != "" {
		queryString = original.RawQuery
	}
	if queryString == "" {
		queryString = u.RawQuery
	}
	if queryString == "" {
		if originalErr == nil {
			queryString = original.RawQuery
		}
	}
	origin := originOf(finalURL)
	if origin == "" {
		return fmt.Errorf("cannot build eportal login URL from %s", safeShortURL(finalURL, 180))
	}
	loginURL := strings.TrimRight(origin, "/") + "/eportal/InterFace.do?method=login"
	service := extractEPortalService(htmlBody)
	if service == "" {
		service = u.Query().Get("service")
	}
	a.log("INFO", "Submitting eportal login: %s service=%s query_len=%d", safeShortURL(loginURL, 180), service, len(queryString))

	form := url.Values{}
	form.Set("userId", a.cfg.Username)
	form.Set("password", a.cfg.Password)
	form.Set("service", service)
	form.Set("queryString", queryString)
	form.Set("operatorPwd", "")
	form.Set("operatorUserId", "")
	form.Set("validcode", "")
	form.Set("passwordEncrypt", "false")

	req, err := http.NewRequest(http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("Referer", finalURL)
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")

	loginResp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	loginBody, _ := io.ReadAll(io.LimitReader(loginResp.Body, 8192))
	loginResp.Body.Close()
	bodyText := strings.TrimSpace(string(loginBody))
	a.log("INFO", "eportal login response: HTTP %d %s", loginResp.StatusCode, short(bodyText, 800))
	if loginResp.StatusCode < 200 || loginResp.StatusCode >= 300 {
		return fmt.Errorf("eportal login HTTP %d: %s", loginResp.StatusCode, bodyText)
	}
	lower := strings.ToLower(bodyText)
	if strings.Contains(lower, `"result":"success"`) || strings.Contains(lower, `"result": "success"`) ||
		strings.Contains(lower, `"success":true`) || strings.Contains(bodyText, "\u8ba4\u8bc1\u6210\u529f") {
		return nil
	}
	if strings.Contains(lower, `"result":"fail"`) || strings.Contains(lower, `"result": "fail"`) ||
		strings.Contains(bodyText, "\u8ba4\u8bc1\u5931\u8d25") || strings.Contains(bodyText, "\u5bc6\u7801\u9519\u8bef") {
		return fmt.Errorf("eportal login failed: %s", short(stripHTML(bodyText), 800))
	}
	return nil
}

func encryptLoginPassword(password, keyB64 string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return "", fmt.Errorf("decode login-croypto failed: %w", err)
	}
	if len(key) != 16 && len(key) != 32 {
		return "", fmt.Errorf("unsupported AES key length: %d", len(key))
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
	a.log("INFO", "Connectivity check: %s", a.cfg.CheckURL)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Proxy:           http.ProxyFromEnvironment,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Get(a.cfg.CheckURL)
	if err != nil {
		a.log("WARN", "Connectivity check request failed: %v", err)
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	a.log("INFO", "Connectivity check response: HTTP %d final=%s", resp.StatusCode, safeShortURL(resp.Request.URL.String(), 180))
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
		a.log("WARN", "Connectivity check final host mismatch: want=%s got=%s", checkHost, finalHost)
	}
	return ok
}

func (a *App) Check() error {
	if a.CheckNetwork() {
		a.log("INFO", "Check result: online")
		return nil
	}
	a.log("WARN", "Check result: offline")
	return errors.New("network unavailable")
}

func (a *App) Status() error {
	if len(a.cfg.Accounts) > 0 {
		fmt.Printf("Account pool: enabled, %d accounts\n", len(a.cfg.Accounts))
	} else {
		fmt.Println("Account pool: not configured")
	}
	if pid, ok := a.heartbeatPID(); ok {
		fmt.Printf("Heartbeat daemon: running (PID: %d)\n", pid)
	} else {
		fmt.Println("Heartbeat daemon: not running")
	}
	if a.CheckNetwork() {
		fmt.Println("Network status: online")
	} else {
		fmt.Println("Network status: offline")
	}
	return nil
}

func (a *App) Heartbeat() error {
	if err := a.LoadConfig(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(a.cfg.Accounts) == 0 {
		return fmt.Errorf("campus account pool is empty; correct example: %s", accountPoolConfigExample)
	}
	startIndex := heartbeatStartAccountIndex(len(a.cfg.Accounts))
	if err := a.activateAccount(startIndex); err != nil {
		return err
	}
	if err := os.WriteFile(a.pidFile, []byte(strconv.Itoa(os.Getpid())), 0644); err != nil {
		return err
	}
	defer os.Remove(a.pidFile)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		a.log("INFO", "Heartbeat daemon exiting")
		os.Remove(a.pidFile)
		os.Exit(0)
	}()

	a.log("INFO", "Heartbeat daemon started, interval %s, current account %s", a.cfg.HeartbeatInterval, a.cfg.Username)
	lastIPs, err := currentInterfaceIPs()
	if err != nil {
		a.log("WARN", "Collect interface IPs failed: %v", err)
	}
	lastFingerprint := interfaceIPFingerprint(lastIPs)
	reloginAttempts := 0
	a.notifyInterfaceIPs("heartbeat started", lastIPs, "", reloginAttempts)

	for {
		online := a.CheckNetwork()
		currentIPs, err := currentInterfaceIPs()
		if err != nil {
			a.log("WARN", "Collect interface IPs failed: %v", err)
		}
		currentFingerprint := interfaceIPFingerprint(currentIPs)
		if err == nil && currentFingerprint != lastFingerprint {
			a.log("INFO", "Interface IPv4 address changed")
			a.notifyInterfaceIPs("interface IPv4 changed", currentIPs, fmt.Sprintf("Previous IPv4 snapshot:\n%s", formatInterfaceIPs(lastIPs)), reloginAttempts)
			lastIPs = currentIPs
			lastFingerprint = currentFingerprint
		}

		if online {
			a.log("INFO", "Heartbeat: network OK")
		} else {
			a.log("WARN", "Heartbeat: network down, attempting re-login")
			reloginAttempts++
			result, err := a.authenticateAccountPool(a.currentAccountIndex, true)
			if err != nil {
				a.log("ERROR", "All campus accounts failed; heartbeat daemon is exiting: %v", err)
				return err
			}
			a.log("INFO", "Re-login completed with account %s after %d attempt(s)", a.cfg.Username, result.Attempts)
			refreshedIPs, err := currentInterfaceIPs()
			if err != nil {
				a.log("WARN", "Collect interface IPs failed after re-login: %v", err)
			}
			if result.SwitchedFrom != "" {
				a.notifyAccountSwitchRecovery(result.SwitchedFrom, a.cfg.Username, refreshedIPs, reloginAttempts)
			} else {
				a.notifyInterfaceIPs("network re-login completed", refreshedIPs, "", reloginAttempts)
			}
			lastIPs = refreshedIPs
			lastFingerprint = interfaceIPFingerprint(refreshedIPs)
		}
		time.Sleep(a.cfg.HeartbeatInterval)
	}
}

func (a *App) StartHeartbeat() error {
	if pid, ok := a.heartbeatPID(); ok && processAlive(pid) {
		a.log("INFO", "Heartbeat daemon already running (PID: %d)", pid)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "heartbeat")
	cmd.Env = environmentWithValue(os.Environ(), heartbeatAccountIndexEnv, strconv.Itoa(a.currentAccountIndex))
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = os.WriteFile(a.pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
	a.log("INFO", "Heartbeat daemon started (PID: %d)", cmd.Process.Pid)
	return cmd.Process.Release()
}

func heartbeatStartAccountIndex(accountCount int) int {
	if accountCount <= 0 {
		return 0
	}
	raw := strings.TrimSpace(os.Getenv(heartbeatAccountIndexEnv))
	index, err := strconv.Atoi(raw)
	if err != nil || index < 0 || index >= accountCount {
		return 0
	}
	return index
}

func environmentWithValue(environment []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		entryKey, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(entryKey, key) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, prefix+value)
}

func (a *App) StopHeartbeat() error {
	pid, ok := a.heartbeatPID()
	if !ok {
		a.log("INFO", "Heartbeat daemon not running")
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err == nil {
		_ = proc.Signal(syscall.SIGTERM)
	}
	_ = os.Remove(a.pidFile)
	a.log("INFO", "Heartbeat daemon stopped (PID: %d)", pid)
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

func currentInterfaceIPs() ([]InterfaceIP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var items []InterfaceIP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			items = append(items, InterfaceIP{Name: iface.Name, IP: ip4.String()})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name == items[j].Name {
			return items[i].IP < items[j].IP
		}
		return items[i].Name < items[j].Name
	})
	return items, nil
}

func interfaceIPFingerprint(items []InterfaceIP) string {
	var parts []string
	for _, item := range items {
		parts = append(parts, item.Name+"="+item.IP)
	}
	return strings.Join(parts, "|")
}

func formatInterfaceIPs(items []InterfaceIP) string {
	if len(items) == 0 {
		return "(no non-loopback IPv4 address found)"
	}
	var b strings.Builder
	for _, item := range items {
		fmt.Fprintf(&b, "- %s: %s\n", item.Name, item.IP)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) notifyInterfaceIPs(reason string, items []InterfaceIP, extra string, attempts int) {
	now := time.Now()
	primaryIP := primaryInterfaceIP(items)
	title, status, timeLabel := mailEventText(reason)
	subject := fmt.Sprintf("[校园网] %s - %s", title, primaryIP)
	body := a.buildNotificationHTML(status, timeLabel, now, items, primaryIP, attempts, extra)
	if err := a.sendMail(subject, body); err != nil {
		a.log("ERROR", "Send notification email failed: %v", err)
		return
	}
	a.log("INFO", "Notification email sent: %s", reason)
}

func (a *App) notifyAccountSwitchRecovery(failedAccount, activeAccount string, items []InterfaceIP, attempts int) {
	now := time.Now()
	primaryIP := primaryInterfaceIP(items)
	message := fmt.Sprintf("账号 %s 失败后已切换到账号 %s，并恢复网络", failedAccount, activeAccount)
	subject := fmt.Sprintf("[校园网] 网络已恢复 - %s", primaryIP)
	body := a.buildNotificationHTML("✅ "+message, "重连时间", now, items, primaryIP, attempts, "")
	if err := a.sendMail(subject, body); err != nil {
		a.log("ERROR", "Send account switch notification email failed: %v", err)
		return
	}
	a.log("INFO", "Notification email sent: %s", message)
}

func (a *App) sendMail(subject, body string) error {
	recipients := parseRecipients(a.cfg.MailTo)
	if len(recipients) == 0 {
		a.log("INFO", "MAIL_TO is empty, skip notification email")
		return nil
	}
	host := strings.TrimSpace(a.cfg.SMTPHost)
	username := strings.TrimSpace(a.cfg.SMTPUsername)
	password := a.cfg.SMTPPassword
	from := strings.TrimSpace(a.cfg.MailFrom)
	if from == "" {
		from = username
	}
	if host == "" || a.cfg.SMTPPort <= 0 || username == "" || password == "" || from == "" {
		return errors.New("SMTP config incomplete; check SMTP_HOST/SMTP_PORT/SMTP_USERNAME/SMTP_PASSWORD/MAIL_FROM")
	}

	msg := buildMailMessage(from, recipients, subject, body)
	addr := net.JoinHostPort(host, strconv.Itoa(a.cfg.SMTPPort))
	auth := smtp.PlainAuth("", username, password, host)
	if a.cfg.SMTPPort == 465 {
		return sendMailTLS(addr, host, auth, from, recipients, msg)
	}
	return smtp.SendMail(addr, auth, from, recipients, msg)
}

func parseRecipients(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	var out []string
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field != "" {
			out = append(out, field)
		}
	}
	return out
}

func buildMailMessage(from string, to []string, subject, body string) []byte {
	fromHeader := formatMailAddress(mailDisplayName(from), from)
	headers := map[string]string{
		"From":                      fromHeader,
		"To":                        strings.Join(to, ", "),
		"Subject":                   encodeMailHeader(subject),
		"MIME-Version":              "1.0",
		"Content-Type":              "text/html; charset=UTF-8",
		"Content-Transfer-Encoding": "8bit",
	}
	order := []string{"From", "To", "Subject", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"}
	var b strings.Builder
	for _, key := range order {
		fmt.Fprintf(&b, "%s: %s\r\n", key, headers[key])
	}
	fmt.Fprint(&b, "\r\n")
	fmt.Fprint(&b, body)
	return []byte(b.String())
}

func mailEventText(reason string) (title, status, timeLabel string) {
	switch reason {
	case "network re-login completed":
		return "网络已恢复", "✅ 校园网已重新连接", "重连时间"
	case "interface IPv4 changed":
		return "网卡 IP 已变化", "✅ 网卡 IP 已变化", "变化时间"
	case "heartbeat started":
		return "监控已启动", "✅ 校园网监控已启动", "启动时间"
	default:
		return "状态通知", "✅ 校园网状态通知", "通知时间"
	}
}

func (a *App) buildNotificationHTML(status, timeLabel string, at time.Time, items []InterfaceIP, primaryIP string, attempts int, extra string) string {
	account := strings.TrimSpace(a.cfg.Username)
	if account == "" {
		account = "-"
	}
	timeText := at.Format("2006-01-02 15:04:05")
	var b strings.Builder
	fmt.Fprint(&b, `<!doctype html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;background:#ffffff;color:#111;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,'Microsoft YaHei',sans-serif;font-size:18px;line-height:1.45;">`)
	fmt.Fprint(&b, `<div style="max-width:720px;margin:0 auto;padding:24px 24px 32px;">`)
	fmt.Fprintf(&b, `<div style="font-size:30px;color:#46c17b;margin:0 0 10px;">%s</div>`, html.EscapeString(status))
	fmt.Fprint(&b, `<table cellspacing="0" cellpadding="0" style="width:100%;border-collapse:collapse;border:1px solid #ddd;margin:0 0 8px;font-size:20px;">`)
	writeSummaryRow(&b, "账号", account, true)
	writeSummaryRow(&b, "主要IP", primaryIP, true)
	writeSummaryRow(&b, timeLabel, timeText, false)
	writeSummaryRow(&b, "尝试次数", fmt.Sprintf("第 %d 次", attempts), false)
	fmt.Fprint(&b, `</table>`)
	if strings.TrimSpace(extra) != "" {
		fmt.Fprintf(&b, `<pre style="margin:10px 0 0;padding:10px;background:#f7f7f7;border:1px solid #e1e1e1;color:#666;font-size:14px;white-space:pre-wrap;">%s</pre>`, html.EscapeString(extra))
	}
	fmt.Fprint(&b, `<div style="font-size:28px;margin:8px 0 12px;">所有网卡 IP</div>`)
	fmt.Fprint(&b, `<table cellspacing="0" cellpadding="0" style="width:100%;border-collapse:collapse;font-size:20px;">`)
	fmt.Fprint(&b, `<tr><th style="border:1px solid #ddd;background:#f7f7f7;padding:10px 12px;text-align:center;font-weight:700;">网卡</th><th style="border:1px solid #ddd;background:#f7f7f7;padding:10px 12px;text-align:center;font-weight:700;">IP 地址</th></tr>`)
	if len(items) == 0 {
		fmt.Fprint(&b, `<tr><td colspan="2" style="padding:8px 4px;color:#777;">未发现非 loopback IPv4 地址</td></tr>`)
	} else {
		for _, item := range items {
			fmt.Fprintf(&b, `<tr><td style="padding:6px 4px;">%s</td><td style="padding:6px 4px;">%s</td></tr>`, html.EscapeString(item.Name), formatIPHTML(item.IP))
		}
	}
	fmt.Fprint(&b, `</table>`)
	fmt.Fprintf(&b, `<div style="margin-top:34px;color:#888;font-size:15px;">此邮件由 campus_monitor 自动发送 · %s</div>`, html.EscapeString(timeText))
	fmt.Fprint(&b, `</div></body></html>`)
	return b.String()
}

func writeSummaryRow(b *strings.Builder, label, value string, linkStyle bool) {
	fmt.Fprintf(b, `<tr><td style="width:38%%;border:1px solid #ddd;background:#f7f7f7;padding:12px 16px;">%s</td><td style="border:1px solid #ddd;padding:12px 16px;">`, html.EscapeString(label))
	if linkStyle {
		fmt.Fprint(b, formatIPOrTextHTML(value))
	} else {
		fmt.Fprint(b, html.EscapeString(value))
	}
	fmt.Fprint(b, `</td></tr>`)
}

func formatIPOrTextHTML(value string) string {
	if net.ParseIP(value) != nil {
		return formatIPHTML(value)
	}
	return fmt.Sprintf(`<span style="color:#278db7;text-decoration:underline;">%s</span>`, html.EscapeString(value))
}

func formatIPHTML(ip string) string {
	escaped := html.EscapeString(ip)
	return fmt.Sprintf(`<span style="color:#278db7;text-decoration:underline;">%s</span>`, escaped)
}

func primaryInterfaceIP(items []InterfaceIP) string {
	if len(items) == 0 {
		return "-"
	}
	best := ""
	bestScore := -1
	for _, item := range items {
		score := interfaceIPScore(item)
		if score > bestScore {
			best = item.IP
			bestScore = score
		}
	}
	if best == "" {
		return items[0].IP
	}
	return best
}

func interfaceIPScore(item InterfaceIP) int {
	name := strings.ToLower(item.Name)
	parsedIP := net.ParseIP(item.IP)
	if parsedIP == nil {
		return 0
	}
	ip := parsedIP.To4()
	if ip == nil {
		return 0
	}
	score := 10
	if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "virbr") {
		score -= 20
	}
	if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") || strings.HasPrefix(name, "wg") {
		score -= 10
	}
	if ip[0] == 10 {
		score += 30
	} else if ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 {
		score += 20
	} else if ip[0] == 192 && ip[1] == 168 {
		score += 15
	}
	return score
}

func mailDisplayName(from string) string {
	local, _, ok := strings.Cut(from, "@")
	if ok && strings.TrimSpace(local) != "" {
		return strings.TrimSpace(local)
	}
	return "campus_monitor"
}

func formatMailAddress(displayName, addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.TrimSpace(displayName) == "" {
		return addr
	}
	return encodeMailHeader(displayName) + " <" + addr + ">"
}

func encodeMailHeader(s string) string {
	return "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
}

func sendMailTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()

	if err := client.Auth(auth); err != nil {
		return err
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(msg); err != nil {
		writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func (a *App) Logout() error {
	_ = a.StopHeartbeat()
	a.log("INFO", "Performing SSO/CAS/eportal logout")

	var failures []string
	if err := a.LogoutEPortal(); err != nil {
		a.log("WARN", "eportal logout failed: %v", err)
		failures = append(failures, err.Error())
	}

	if err := a.logoutGET(a.cfg.SSOLogoutURL); err != nil {
		a.log("WARN", "SSO logout failed: %v", err)
		failures = append(failures, err.Error())
	}
	casLogoutURL := strings.TrimRight(a.cfg.PortalBase, "/") + "/cas-sso/logout?service=" + url.QueryEscape(strings.TrimRight(a.cfg.PortalBase, "/")+"/portal/pc/offlineSuccess")
	if err := a.logoutGET(casLogoutURL); err != nil {
		a.log("WARN", "CAS logout failed: %v", err)
		failures = append(failures, err.Error())
	}

	time.Sleep(2 * time.Second)
	if a.CheckNetwork() {
		return errors.New("logout submitted but connectivity check still shows online")
	}
	a.log("INFO", "Logout completed, connectivity check is offline")
	if len(failures) > 0 {
		a.log("WARN", "Logout completed with non-fatal endpoint errors: %s", strings.Join(failures, "; "))
	}
	return nil
}

func (a *App) LogoutEPortal() error {
	base := strings.TrimRight(a.cfg.PortalBase, "/")
	var failures []string

	info, err := a.eportalOnlineInfo()
	if err != nil {
		a.log("WARN", "Get eportal online user info failed: %v", err)
		failures = append(failures, err.Error())
	}
	userIndex := firstNonEmpty(info["userIndex"], info["userindex"], info["user_index"])
	if userIndex != "" {
		form := url.Values{}
		form.Set("userIndex", userIndex)
		if err := a.logoutForm(base+"/eportal/InterFace.do?method=logout", form); err != nil {
			failures = append(failures, err.Error())
		}
	} else {
		a.log("WARN", "eportal online user info did not include userIndex")
	}

	req, err := http.NewRequest(http.MethodPost, base+"/eportal/network/offline", strings.NewReader("{}"))
	if err != nil {
		failures = append(failures, err.Error())
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("isportal", "true")
		if err := a.logoutRequest(req, "eportal network offline"); err != nil {
			failures = append(failures, err.Error())
		}
	}

	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func (a *App) eportalOnlineInfo() (map[string]string, error) {
	endpoint := strings.TrimRight(a.cfg.PortalBase, "/") + "/eportal/InterFace.do?method=getOnlineUserInfo"
	info, err := a.eportalOnlineInfoRequest(http.MethodGet, endpoint)
	if err == nil && firstNonEmpty(info["userIndex"], info["userindex"], info["user_index"]) != "" {
		return info, nil
	}
	postInfo, postErr := a.eportalOnlineInfoRequest(http.MethodPost, endpoint)
	if postErr == nil {
		if firstNonEmpty(postInfo["userIndex"], postInfo["userindex"], postInfo["user_index"]) != "" {
			return postInfo, nil
		}
		if err == nil {
			return postInfo, nil
		}
	}
	if err != nil {
		return info, err
	}
	return info, nil
}

func (a *App) eportalOnlineInfoRequest(method, endpoint string) (map[string]string, error) {
	req, err := http.NewRequest(method, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	resp.Body.Close()
	text := strings.TrimSpace(string(body))
	a.log("INFO", "eportal online info %s response: HTTP %d %s", method, resp.StatusCode, short(text, 600))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseJSONStrings(body), fmt.Errorf("getOnlineUserInfo HTTP %d: %s", resp.StatusCode, short(text, 600))
	}
	return parseJSONStrings(body), nil
}

func (a *App) logoutForm(endpoint string, form url.Values) error {
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	return a.logoutRequest(req, endpoint)
}

func (a *App) logoutGET(endpoint string) error {
	resp, err := a.client.Get(endpoint)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	text := strings.TrimSpace(stripHTML(string(body)))
	a.log("INFO", "Logout GET %s -> HTTP %d %s", safeShortURL(endpoint, 160), resp.StatusCode, short(text, 300))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("GET %s HTTP %d", safeShortURL(endpoint, 120), resp.StatusCode)
	}
	return nil
}

func (a *App) logoutRequest(req *http.Request, label string) error {
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	text := strings.TrimSpace(string(body))
	a.log("INFO", "%s response: HTTP %d %s", label, resp.StatusCode, short(stripHTML(text), 500))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s HTTP %d: %s", label, resp.StatusCode, short(stripHTML(text), 500))
	}
	if logoutResponseFailed(text) {
		return fmt.Errorf("%s failed: %s", label, short(stripHTML(text), 500))
	}
	return nil
}

func logoutResponseFailed(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, `"result":"fail"`) || strings.Contains(lower, `"result": "fail"`) ||
		strings.Contains(lower, `"success":false`) || strings.Contains(text, "\u4e0b\u7ebf\u5931\u8d25") ||
		strings.Contains(text, "\u6ce8\u9500\u5931\u8d25") {
		return true
	}
	return false
}

func parseJSONStrings(body []byte) map[string]string {
	out := map[string]string{}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err == nil {
		for key, value := range data {
			switch v := value.(type) {
			case string:
				out[key] = v
			case float64, bool:
				out[key] = fmt.Sprint(v)
			}
		}
	}
	text := string(body)
	for _, key := range []string{"userIndex", "userindex", "user_index"} {
		if out[key] != "" {
			continue
		}
		re := regexp.MustCompile(`(?i)"` + regexp.QuoteMeta(key) + `"\s*:\s*"([^"]+)"`)
		if m := re.FindStringSubmatch(text); len(m) >= 2 {
			out[key] = m[1]
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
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

	a.log("INFO", "Capture interface: %s", iface)
	a.log("INFO", "Capture file: %s", pcapPath)
	a.log("INFO", "Capture filter: %s", filter)

	logFile, _ := os.OpenFile(tcpdumpLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if logFile != nil {
		defer logFile.Close()
	}

	cmd := exec.Command("tcpdump", "-U", "-i", iface, "-s0", "-n", "-w", pcapPath, filter)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start tcpdump: %w", err)
	}
	a.log("INFO", "tcpdump started PID=%d", cmd.Process.Pid)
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

	a.log("INFO", "Capture finished: %s", pcapPath)
	if out, err := exec.Command("tcpdump", "-A", "-nn", "-r", pcapPath).CombinedOutput(); err == nil {
		_ = os.WriteFile(textPath, out, 0600)
		a.log("INFO", "Capture text: %s", textPath)
	} else {
		a.log("WARN", "Failed to export capture text: %v", err)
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
	return "", errors.New("cannot determine default interface, verify route/ifconfig is available")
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

func summarizeLoginFailure(raw string) string {
	candidates := []string{}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?is)<[^>]*(?:error|message|tips|alert)[^>]*>(.*?)</[^>]+>`),
		regexp.MustCompile(`(?is)["'](?:error|message|msg|tips|notice|description)["']\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?is)(用户名或密码错误|密码错误|账号或密码错误|认证失败|登录失败|用户不存在|账户不存在|账号不存在|密码不正确|验证码错误|已被锁定|账号已停用|用户已在线)`),
	}
	for _, re := range patterns {
		matches := re.FindAllStringSubmatch(raw, 8)
		for _, match := range matches {
			if len(match) >= 2 {
				text := strings.TrimSpace(stripHTML(unescapeJSString(match[1])))
				if text != "" {
					candidates = append(candidates, text)
				}
			}
		}
	}
	for _, candidate := range candidates {
		if !looksLikePageConfig(candidate) {
			return candidate
		}
	}
	text := stripHTML(raw)
	parts := strings.Fields(text)
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		if looksLikePageConfig(part) {
			continue
		}
		filtered = append(filtered, part)
		if len(strings.Join(filtered, " ")) > 800 {
			break
		}
	}
	if len(filtered) == 0 {
		return short(text, 800)
	}
	return short(strings.Join(filtered, " "), 800)
}

func looksLikePageConfig(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.Contains(lower, "dictconfig") ||
		strings.Contains(lower, "customlayoutdistance") ||
		strings.Contains(lower, "usernamepassword.svg") ||
		strings.Contains(lower, "backgroundsize") ||
		strings.HasPrefix(lower, "{") ||
		strings.HasPrefix(lower, "body")
}

func unescapeJSString(s string) string {
	replacer := strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\/`, `/`, `\n`, " ", `\r`, " ", `\t`, " ")
	return replacer.Replace(s)
}

func extractHTMLRedirect(html string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?is)(?:top\.)?(?:self\.)?(?:window\.)?location\.href\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?is)(?:top\.)?(?:self\.)?(?:window\.)?location\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?is)location\.replace\(\s*["']([^"']+)["']\s*\)`),
		regexp.MustCompile(`(?is)location\.assign\(\s*["']([^"']+)["']\s*\)`),
		regexp.MustCompile(`(?is)<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["'][^"']*url=([^"']+)["']`),
	}
	for _, re := range patterns {
		m := re.FindStringSubmatch(html)
		if len(m) >= 2 {
			return normalizeHTMLURL(strings.TrimSpace(m[1]))
		}
	}
	return ""
}

func normalizeHTMLURL(raw string) string {
	replacer := strings.NewReplacer("&amp;", "&", "&#38;", "&", "\\/", "/", "\\u0026", "&")
	return replacer.Replace(raw)
}

func isEPortalIndexURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.Contains(strings.ToLower(raw), "/eportal/index.jsp")
	}
	return strings.Contains(strings.ToLower(u.Path), "/eportal/index.jsp")
}

func isPortalMainURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.Contains(strings.ToLower(raw), "/portal/portal-main")
	}
	return strings.Contains(strings.ToLower(u.Path), "/portal/portal-main")
}

func extractEPortalService(html string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?is)<input[^>]+name=["']service["'][^>]+value=["']([^"']*)["']`),
		regexp.MustCompile(`(?is)<input[^>]+value=["']([^"']*)["'][^>]+name=["']service["']`),
		regexp.MustCompile(`(?is)<option[^>]+value=["']([^"']+)["'][^>]*selected`),
		regexp.MustCompile(`(?is)service\s*[:=]\s*["']([^"']+)["']`),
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
	fmt.Print(`Campus Network Auth (Go)

Usage:
  gologin init                   Interactive configuration
  gologin login                  Login with account pool, start heartbeat, and return
  gologin check                  Check connectivity
  gologin status                 Show status
  gologin heartbeat              Run heartbeat daemon in foreground
  gologin stop                   Stop heartbeat daemon
  gologin logout                 Logout and stop heartbeat
  gologin logpath                Print log file path
  gologin capture                Capture packets and perform a login
`)
}
