package main

// Milan — Minimalist Script Executor for macOS and Linux
//
// Single binary: control commands + embedded HTTP server.
//
//	milan start [--standalone]   Start the server daemon
//	milan stop                   Stop the server
//	milan restart [--standalone] Restart
//	milan status                 Show status
//	milan log                    Tail the log
//	milan whoami                 Check identity with Dylan
//	milan ensure                 Run only on the home network (see ensure.go)
//
// URL schema: http://mi.lan/<script>/<arg>
//             http://mi.lan/stream/<script>/<arg>  (SSE)

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// version is stamped from the tag at build time (-ldflags -X, see Makefile and
// build.sh): the literal it replaced shipped 2.2.0 as 2.1.0. A plain `go build`
// cannot know it and says "dev"; Go's own git stamp does not help here, since
// the module path carries no /v2 and so reads every tag as v0.0.0.
var version = "dev"

// identityAttempts is how often the dylan handshake is tried before giving up;
// see checkIdentity for why the first attempt regularly needs a second chance.
const identityAttempts = 3

var (
	// Tried in order, so a compiled binary (no extension) wins over a
	// same-named script: that is how a slow script gets replaced by a ported
	// one without the endpoint URL changing. See cmd/livesync.
	scriptExtensions = []string{"", ".rb", ".sh", ".py"}
	scriptSubdirs    = []string{"custom", ""}
)

// isScriptFile reports whether path can be run for the given extension. The
// empty extension means "a compiled binary", so it has to be a regular
// executable file — without that check a directory would match.
func isScriptFile(path, ext string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return ext != "" || fi.Mode().Perm()&0o111 != 0
}

// ─── Paths ────────────────────────────────────────────────────────────────────

// selfDir returns the directory of the real binary (symlinks resolved).
// Falls back to CWD when run via "go run".
func selfDir() string {
	exe, err := os.Executable()
	if err != nil {
		cwd, _ := os.Getwd()
		return cwd
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		real = exe
	}
	return filepath.Dir(real)
}

var (
	base    = selfDir()
	pidFile = filepath.Join(base, "milan.pid")
	logPath = filepath.Join(base, "milan.log")
	jobsDir = filepath.Join(base, "data", "jobs")
)

// ─── Config ───────────────────────────────────────────────────────────────────

type NoteSource struct {
	ID   string `yaml:"id"`
	Path string `yaml:"path"`
}

type MilanConfig struct {
	Name         string            `yaml:"name"` // agent name claimed at Dylan; see ownName
	Port         int               `yaml:"port"`
	Bind         string            `yaml:"bind"`
	AllowedIPs   []string          `yaml:"allowed_ips"`
	ScriptsDir   string            `yaml:"scripts_dir"`
	Secrets      map[string]string `yaml:"secrets"`
	Notes        []NoteSource      `yaml:"notes"`
	CronInterval int               `yaml:"cron_interval"`
	ScriptEnv    ScriptEnv         `yaml:"script_env"`
	HomeNetwork  HomeNetwork       `yaml:"home_network"` // only read by `milan ensure`
}

// ScriptEnv is what scripts get on top of milan's own environment. That
// environment depends on how milan was started — a launchd plist or systemd
// unit is sparse, a terminal is not — so a script that works when milan runs
// by hand can fail under the service manager. Settings here apply either way,
// and they live in config.yaml rather than in a root-owned plist.
type ScriptEnv struct {
	PathPrepend []string          `yaml:"path_prepend"` // "~" expands to $HOME
	Vars        map[string]string `yaml:"vars"`         // set or override; "~" expands
}

type Config struct {
	Milan MilanConfig `yaml:"milan"`
}

func loadConfig() (*Config, error) {
	path := filepath.Join(base, "config.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config not found: %s", path)
	}
	cfg, err := parseConfig(data, base)
	if err != nil {
		return nil, err
	}
	// A folder that cannot be created shows as an empty script list.
	_ = os.MkdirAll(cfg.Milan.ScriptsDir, 0o755)
	return cfg, nil
}

// parseConfig reads the text of a config.yaml and fills in the defaults. A
// relative scripts_dir counts from dir. It touches no file, so a test can
// hand it any text.
func parseConfig(data []byte, dir string) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("config parse error: %w", err)
	}
	m := &cfg.Milan
	if m.Port == 0 {
		m.Port = 8080
	}
	if m.ScriptsDir == "" {
		m.ScriptsDir = "./scripts"
	}
	if m.CronInterval == 0 {
		m.CronInterval = 300
	}
	// time.NewTicker panics on an interval below zero, and startCron hands
	// it this one as soon as a cron-runner script exists.
	if m.CronInterval < 0 {
		return nil, fmt.Errorf("config error: cron_interval is %d, it must be a number of seconds above 0", m.CronInterval)
	}
	if !filepath.IsAbs(m.ScriptsDir) {
		m.ScriptsDir = filepath.Join(dir, m.ScriptsDir)
	}
	return &cfg, nil
}

// listenAddr is what serve binds. Empty bind keeps the historic behaviour —
// all interfaces; anything else narrows the listener to that one address. On
// a machine with a public interface that is the difference between "protected
// by the firewall" and "not listening there at all".
func (c *Config) listenAddr() string {
	return net.JoinHostPort(c.Milan.Bind, strconv.Itoa(c.Milan.Port))
}

// controlURL is where the control commands (start's health poll, status)
// reach their own server. Unbound, that is loopback; with bind set, loopback
// no longer answers and the bind address is the only door in.
func (c *Config) controlURL(path string) string {
	host := c.Milan.Bind
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(c.Milan.Port)) + path
}

func (c *Config) allowed(ip string) bool {
	if ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	// A machine calling its own bound address arrives with that address as
	// the source — the same self-trust as loopback. Without this, bind would
	// break every control command on a host whose own IP is not allowlisted.
	if c.Milan.Bind != "" && ip == c.Milan.Bind {
		return true
	}
	for _, pattern := range c.Milan.AllowedIPs {
		if matchIP(pattern, ip) {
			return true
		}
	}
	return false
}

// matchIP compares an address with an allowlist entry, in which "*" stands
// for one or more digits ("192.168.1.*"). Written out by hand: the regexp it
// replaces was compiled anew for every entry on every request.
func matchIP(pattern, ip string) bool {
	star := strings.IndexByte(pattern, '*')
	if star < 0 {
		return pattern == ip
	}
	if !strings.HasPrefix(ip, pattern[:star]) {
		return false
	}
	rest, tail := ip[star:], pattern[star+1:]
	digits := 0
	for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}
	// The star takes at least one digit; try every length, longest first.
	for n := digits; n >= 1; n-- {
		if matchIP(tail, rest[n:]) {
			return true
		}
	}
	return false
}

// ─── Ruby discovery ───────────────────────────────────────────────────────────

// rubyBin is looked up on first use. As a package variable it ran
// `ruby --version` at the start of every milan command, `status` included.
var rubyBin = sync.OnceValue(func() string {
	// If PATH ruby is already >= 3, use it as-is.
	if out, err := exec.Command("ruby", "--version").Output(); err == nil {
		s := string(out)
		if strings.Contains(s, "ruby 3") || strings.Contains(s, "ruby 4") {
			return "ruby"
		}
	}
	home, _ := os.UserHomeDir()
	rbenvRoot := os.Getenv("RBENV_ROOT")
	if rbenvRoot == "" {
		rbenvRoot = filepath.Join(home, ".rbenv")
	}
	candidates := []string{
		filepath.Join(rbenvRoot, "shims", "ruby"),
		filepath.Join(home, ".asdf", "shims", "ruby"),
		filepath.Join(home, ".local", "share", "mise", "shims", "ruby"),
		filepath.Join(home, ".mise", "shims", "ruby"),
		"/opt/homebrew/bin/ruby",
		"/usr/local/bin/ruby",
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		out, err := exec.Command(path, "--version").Output()
		if err != nil {
			continue
		}
		s := string(out)
		if strings.Contains(s, "ruby 3") || strings.Contains(s, "ruby 4") {
			return path
		}
	}
	return "ruby"
})

// ─── Script environment ───────────────────────────────────────────────────────

// buildScriptEnv returns the environment every script runs with: base (milan's
// own), then the configured vars, then the configured PATH entries in front.
//
// One default on top: a service manager usually starts milan without any
// locale, and then Ruby and Python read script output as ASCII and fail on the
// first file name with an umlaut. If none of LC_ALL, LC_CTYPE and LANG is set
// after the config is applied, LANG gets a UTF-8 locale — en_US.UTF-8 on
// macOS, C.UTF-8 elsewhere (the one locale every glibc and musl system has).
func buildScriptEnv(base []string, se ScriptEnv, home, goos string) []string {
	expand := func(v string) string {
		if v == "~" {
			return home
		}
		if strings.HasPrefix(v, "~/") {
			return filepath.Join(home, v[2:])
		}
		return v
	}

	var keys []string
	vals := map[string]string{}
	set := func(k, v string) {
		if _, ok := vals[k]; !ok {
			keys = append(keys, k)
		}
		vals[k] = v
	}
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			set(k, v)
		}
	}

	names := make([]string, 0, len(se.Vars))
	for k := range se.Vars {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		set(k, expand(se.Vars[k]))
	}

	if vals["LC_ALL"] == "" && vals["LC_CTYPE"] == "" && vals["LANG"] == "" {
		if goos == "darwin" {
			set("LANG", "en_US.UTF-8")
		} else {
			set("LANG", "C.UTF-8")
		}
	}

	if len(se.PathPrepend) > 0 {
		path := vals["PATH"]
		if path == "" {
			path = "/usr/bin:/bin:/usr/sbin:/sbin"
		}
		have := map[string]bool{}
		for _, p := range strings.Split(path, ":") {
			have[p] = true
		}
		var front []string
		for _, p := range se.PathPrepend {
			if p = expand(p); p != "" && !have[p] {
				front = append(front, p)
				have[p] = true
			}
		}
		if len(front) > 0 {
			set("PATH", strings.Join(front, ":")+":"+path)
		}
	}

	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+vals[k])
	}
	return env
}

// lookPathIn finds name on the PATH of env, the way a shell started with that
// environment would. exec.Command looks only at milan's own PATH. Not found
// returns name unchanged, so the caller gets the usual "not found" error.
func lookPathIn(env []string, name string) string {
	path := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	return name
}

// describeScriptEnv is the startup line: which PATH entries and variable names
// the config adds, and the locale scripts end up with. Variable values stay
// out of it — the section is a natural place for tokens.
func describeScriptEnv(se ScriptEnv, env []string) string {
	var parts []string
	if len(se.PathPrepend) > 0 {
		parts = append(parts, "PATH+ "+strings.Join(se.PathPrepend, ":"))
	}
	if len(se.Vars) > 0 {
		names := make([]string, 0, len(se.Vars))
		for k := range se.Vars {
			names = append(names, k)
		}
		sort.Strings(names)
		parts = append(parts, "vars "+strings.Join(names, ", "))
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "LANG=") {
			parts = append(parts, kv)
		}
	}
	if len(parts) == 0 {
		return "inherited"
	}
	return strings.Join(parts, " · ")
}

// ─── Script helpers ───────────────────────────────────────────────────────────

var scriptNameRE = regexp.MustCompile(`\A[\w-]+\z`)

func buildCmd(scriptPath, argument string) []string {
	var args []string
	switch strings.ToLower(filepath.Ext(scriptPath)) {
	case ".rb":
		args = []string{rubyBin(), scriptPath}
	case ".sh":
		args = []string{"sh", scriptPath}
	case ".py":
		args = []string{"python3", scriptPath}
	default:
		args = []string{scriptPath}
	}
	if argument != "" {
		args = append(args, argument)
	}
	return args
}

// ─── Process groups ───────────────────────────────────────────────────────────

// running holds the process group of every script that is still running,
// keyed by pid (a group leader's pid is its group id).
var running sync.Map

// ownGroup gives a script its own process group and makes the timeout kill
// the whole group. Killing only the script left its children running: `sh`
// died, the `sleep` or `rsync` it had started did not.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// runTracked starts cmd, waits for it and keeps its group in `running`
// meanwhile, so that a stopping milan can take its scripts with it.
func runTracked(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	running.Store(pid, struct{}{})
	defer running.Delete(pid)
	return cmd.Wait()
}

// stopRunning ends every script still running. In their own groups they are
// out of reach of the terminal's Ctrl-C and of launchd's cleanup, which both
// act on milan's group.
func stopRunning() {
	running.Range(func(pid, _ any) bool {
		// A group that has ended by itself needs no signal.
		_ = syscall.Kill(-pid.(int), syscall.SIGTERM)
		return true
	})
}

// ─── Request payload ──────────────────────────────────────────────────────────

// maxPayload caps what a caller can send to a script's stdin. Bodies are held
// in memory for signature verification, so this cap is what stands between a
// large POST and an OOM.
const maxPayload = 10 << 20

// readPayload drains the request body for a script route: the raw bytes
// become the script's stdin, and — when the config lists a secret for this
// script — they are what the caller's signature must match. Returns false
// after having written the HTTP error itself.
//
// The scheme is GitHub's, so real webhook senders and a one-line openssl call
// both work unchanged:
//
//	X-Hub-Signature-256: sha256=<hex hmac-sha256 of the raw body>
//
// The IP allowlist has already run at this point and stays in force: inside
// the LAN the signature is a second factor, and for callers whose address
// cannot be pinned (a cloud webhook arriving through the reverse proxy) the
// proxy is what gets allowlisted while the signature does the real work.
func (s *Server) readPayload(w http.ResponseWriter, r *http.Request, scriptName string) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPayload))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.logf("warn", "%s: payload over %d bytes", scriptName, maxPayload)
			http.Error(w, "Payload too large", http.StatusRequestEntityTooLarge)
		} else {
			s.logf("warn", "%s: payload read: %v", scriptName, err)
			http.Error(w, "Body read error", http.StatusBadRequest)
		}
		return nil, false
	}
	secret := s.config.Milan.Secrets[scriptName]
	if secret == "" {
		return body, true
	}
	if !validSignature(secret, body, r.Header.Get("X-Hub-Signature-256")) {
		s.logf("warn", "%s: bad or missing signature", scriptName)
		http.Error(w, "Invalid signature", http.StatusForbidden)
		return nil, false
	}
	return body, true
}

// validSignature checks a GitHub-style signature header against the raw body.
// The comparison is constant-time; comparing the hex strings with == would
// leak how many leading characters matched.
func validSignature(secret string, body []byte, header string) bool {
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// ─── Server ───────────────────────────────────────────────────────────────────

type Server struct {
	config    *Config
	requests  atomic.Int64
	scripts   atomic.Int64
	startedAt time.Time
	jobsMu    sync.Mutex
	// signWarning is set at startup when the binary's code signature will not
	// keep its macOS grants (see signatureWarning); empty otherwise.
	signWarning string
	// env is what every script runs with (see buildScriptEnv); nil inherits
	// milan's own environment unchanged.
	env []string
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	ip := extractIP(r)
	if !s.config.allowed(ip) {
		s.logf("warn", "Blocked: %s -> %s", ip, r.URL.Path)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}
	s.route(w, r, ip)
}

func extractIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, ip string) {
	p := r.URL.Path
	// Routes that take a caller's text out of the path (script arguments, note
	// names, job ids) split the still-escaped path and decode each part once.
	// r.URL.Path is already decoded; decoding it again dropped every argument
	// with a literal "%" and turned "%2541" into "A".
	ep := r.URL.EscapedPath()
	switch {
	case p == "/" || p == "/status":
		s.handleStatus(w)
	case p == "/health":
		w.Header().Set("Content-Type", "text/plain")
		if s.signWarning != "" {
			w.Header().Set("X-Milan-Warning", s.signWarning)
		}
		// The reply is on its way to the client; if the client is gone there is nobody to tell.
		_, _ = fmt.Fprint(w, "OK")
	case p == "/list":
		writeJSON(w, map[string]any{"scripts": s.listScripts()})
	case p == "/jobs/pending":
		writeJSON(w, s.pendingJobs())
	case p == "/jobs" || p == "/jobs/all":
		writeJSON(w, s.allJobs())
	case strings.HasPrefix(p, "/jobs/ack/"):
		jobID, _ := url.PathUnescape(strings.TrimPrefix(ep, "/jobs/ack/"))
		if err := s.acknowledgeJob(jobID); err != nil {
			s.logf("error", "acknowledge %s: %v", jobID, err)
			http.Error(w, "Storage error", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintf(w, "acknowledged: %s", jobID)
	case p == "/widgets":
		s.handleWidgetList(w)
	case strings.HasPrefix(p, "/widget/"):
		s.handleWidget(w, r, strings.TrimPrefix(p, "/widget/"))
	case p == "/notes":
		writeJSON(w, s.listNoteSources())
	case strings.HasPrefix(p, "/notes/"):
		s.handleNotes(w, r, ep)
	case strings.HasPrefix(p, "/stream/"):
		rest := strings.TrimPrefix(ep, "/stream/")
		scriptName, arg := splitScriptPath(rest)
		s.streamScript(w, r, scriptName, arg, ip)
	default:
		rest := strings.TrimPrefix(ep, "/")
		scriptName, arg := splitScriptPath(rest)
		if scriptName == "" {
			http.NotFound(w, r)
			return
		}
		s.executeScript(w, r, scriptName, arg, ip)
	}
}

// splitScriptPath takes the escaped path below the route prefix.
func splitScriptPath(rest string) (script, arg string) {
	parts := strings.SplitN(rest, "/", 2)
	script = parts[0]
	if len(parts) > 1 {
		arg, _ = url.PathUnescape(parts[1])
	}
	return
}

func (s *Server) handleStatus(w http.ResponseWriter) {
	uptime := time.Since(s.startedAt).Round(time.Second)
	data := map[string]any{
		"service":           "milan",
		"version":           version,
		"listen":            s.config.listenAddr(),
		"uptime_seconds":    int(uptime.Seconds()),
		"requests":          s.requests.Load(),
		"scripts_run":       s.scripts.Load(),
		"available_scripts": s.listScripts(),
		"scripts_dir":       s.config.Milan.ScriptsDir,
	}
	if s.signWarning != "" {
		data["warning"] = s.signWarning
	}
	writeJSON(w, data)
}

// ─── Script lookup ────────────────────────────────────────────────────────────

func (s *Server) findScript(name string) string {
	dir := s.config.Milan.ScriptsDir
	for _, sub := range scriptSubdirs {
		for _, ext := range scriptExtensions {
			var path string
			if sub == "" {
				path = filepath.Join(dir, name+ext)
			} else {
				path = filepath.Join(dir, sub, name+ext)
			}
			if isScriptFile(path, ext) && hasEntry(path) {
				return path
			}
		}
	}
	return ""
}

// hasEntry reports whether the folder of path lists the file under exactly
// this name. A file system that ignores case opens locked.sh for "LOCKED.sh"
// as well. The secret of a script is looked up under the name in the request,
// so a script with a secret ran without a signature under another spelling.
// A name counts only as the folder spells it, as on a file system that tells
// case apart.
func hasEntry(path string) bool {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return false
	}
	name := filepath.Base(path)
	for _, e := range entries {
		if e.Name() == name {
			return true
		}
	}
	return false
}

func (s *Server) listScripts() []string {
	dir := s.config.Milan.ScriptsDir
	seen := map[string]bool{}
	for _, sub := range scriptSubdirs {
		var d string
		if sub == "" {
			d = dir
		} else {
			d = filepath.Join(dir, sub)
		}
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			for _, ext := range scriptExtensions {
				if ext == "" {
					// HasSuffix(name, "") is always true, so match explicitly:
					// no extension, and executable
					if filepath.Ext(name) == "" && isScriptFile(filepath.Join(d, name), "") {
						seen[name] = true
						break
					}
					continue
				}
				if strings.HasSuffix(name, ext) {
					seen[strings.TrimSuffix(name, ext)] = true
					break
				}
			}
		}
	}
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

// ─── Sync execution ───────────────────────────────────────────────────────────

func (s *Server) executeScript(w http.ResponseWriter, r *http.Request, scriptName, argument, clientIP string) {
	if !scriptNameRE.MatchString(scriptName) {
		s.logf("warn", "Invalid script name: %s", scriptName)
		http.Error(w, "Invalid script name", http.StatusForbidden)
		return
	}
	scriptPath := s.findScript(scriptName)
	if scriptPath == "" {
		s.logf("warn", "Script not found: %s", scriptName)
		http.NotFound(w, r)
		return
	}
	payload, ok := s.readPayload(w, r, scriptName)
	if !ok {
		return
	}
	s.logf("info", "%s -> %s(%s)", clientIP, scriptName, argument)

	start := time.Now()
	output, ok, timedOut := runScript(scriptPath, argument, payload, s.env)
	dur := time.Since(start)
	s.scripts.Add(1)

	switch {
	case timedOut:
		s.logf("warn", "%s timed out", scriptName)
		http.Error(w, "Timeout (>5s)", http.StatusUnprocessableEntity)
	case ok:
		s.logf("info", "%s completed (%dms)", scriptName, dur.Milliseconds())
		if isHTMLOutput(output) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		_, _ = fmt.Fprint(w, output)
	default:
		s.logf("warn", "%s failed: %s", scriptName, output)
		http.Error(w, output, http.StatusUnprocessableEntity)
	}
}

// Scripts may return full HTML pages (e.g. the fileregister album script);
// sniff the prefix so browsers render them instead of showing source.
func isHTMLOutput(out string) bool {
	// Case-insensitive: Hugo's minifier writes "<!doctype html>".
	t := strings.ToLower(strings.TrimSpace(out[:min(len(out), 64)]))
	return strings.HasPrefix(t, "<!doctype") || strings.HasPrefix(t, "<html")
}

func runScript(scriptPath, argument string, stdin []byte, env []string) (output string, ok bool, timedOut bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	args := buildCmd(scriptPath, argument)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = env
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	// Forked Hintergrundprozesse erben stdout — ohne WaitDelay würde
	// Wait trotz Timeout auf Pipe-EOF warten.
	cmd.WaitDelay = 2 * time.Second
	ownGroup(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := runTracked(cmd)
	output = strings.TrimSpace(out.String())

	if ctx.Err() == context.DeadlineExceeded {
		return "Timeout (>5s)", false, true
	}
	return output, err == nil, false
}

// ─── SSE streaming ────────────────────────────────────────────────────────────

func (s *Server) streamScript(w http.ResponseWriter, r *http.Request, scriptName, argument, clientIP string) {
	if !scriptNameRE.MatchString(scriptName) {
		s.logf("warn", "Invalid script name: %s", scriptName)
		http.Error(w, "Invalid script name", http.StatusForbidden)
		return
	}
	scriptPath := s.findScript(scriptName)
	if scriptPath == "" {
		s.logf("warn", "Stream: script not found: %s", scriptName)
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}
	// Before the SSE headers: a payload or signature error still goes out as a
	// plain HTTP status here, not as a mislabeled event stream.
	payload, ok := s.readPayload(w, r, scriptName)
	if !ok {
		return
	}

	s.logf("info", "%s ~> %s(%s) [stream]", clientIP, scriptName, argument)
	s.scripts.Add(1)

	// The script starts before the SSE headers go out. A script that cannot
	// start is then a plain 500; after the headers it was an event stream that
	// ended without an event, which the pad showed as a clean finish.
	pr, pw, err := os.Pipe()
	if err != nil {
		s.logf("error", "Pipe error: %v", err)
		http.Error(w, "Cannot start script: "+err.Error(), http.StatusInternalServerError)
		return
	}

	args := buildCmd(scriptPath, argument)
	// Bewusst kein kurzes Timeout — Streams dürfen als Hintergrund-Job
	// weiterlaufen. Die 1h-Obergrenze fängt nur echt hängende Skripte ab,
	// deren Goroutine sonst für immer in Wait() stecken bliebe.
	runCtx, cancelRun := context.WithTimeout(context.Background(), time.Hour)
	defer cancelRun()
	cmd := exec.CommandContext(runCtx, args[0], args[1:]...)
	cmd.Env = s.env
	cmd.WaitDelay = 5 * time.Second
	if len(payload) > 0 {
		cmd.Stdin = bytes.NewReader(payload)
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	ownGroup(cmd)
	if err := cmd.Start(); err != nil {
		// The start has failed and its error is reported.
		_ = pw.Close()
		_ = pr.Close()
		s.logf("error", "Start error: %v", err)
		http.Error(w, "Cannot start script: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Only the script writes to the pipe from here on.
	_ = pw.Close()
	running.Store(cmd.Process.Pid, struct{}{})
	defer running.Delete(cmd.Process.Pid)

	w.Header().Set("Content-Type", "text/event-stream; charset=UTF-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ctx := r.Context()
	silent := false
	jobID := fmt.Sprintf("%s_%s", scriptName, time.Now().Format("20060102_150405"))
	jobLogPath := filepath.Join(jobsDir, jobID+".log")

	// Hintergrund-Ausgabe streamt direkt ins Job-Log auf Platte — ein
	// unbegrenzter In-Memory-Puffer wäre bei dauerschreibenden Skripten
	// ein OOM-Risiko.
	var jobLog *os.File
	goSilent := func() {
		if silent {
			return
		}
		silent = true
		// A folder that cannot be created makes os.Create fail, and that is logged.
		_ = os.MkdirAll(jobsDir, 0o755)
		f, err := os.Create(jobLogPath)
		if err != nil {
			s.logf("error", "%s job log: %v", scriptName, err)
		}
		jobLog = f
		s.logf("info", "%s → background (%s)", scriptName, jobID)
	}
	// toJobLog writes one line of output to the job log. After the first
	// failed write the log is closed and the rest of the output is dropped,
	// with one line in milan's own log that says so.
	toJobLog := func(line string) {
		if jobLog == nil {
			return
		}
		if _, err := fmt.Fprintln(jobLog, line); err != nil {
			s.logf("error", "%s job log incomplete: %v", scriptName, err)
			_ = jobLog.Close()
			jobLog = nil
		}
	}

	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()

		// Detect client disconnect
		select {
		case <-ctx.Done():
			goSilent()
		default:
		}

		if silent {
			toJobLog(line)
			continue
		}

		var writeErr error
		if payload, ok := strings.CutPrefix(line, "MILAN_PROMPT "); ok {
			_, writeErr = fmt.Fprintf(w, "event: input_request\ndata: %s\n\n", afterLastCR(payload))
		} else {
			_, writeErr = fmt.Fprintf(w, "data: %s\n\n", afterLastCR(line))
		}
		if writeErr != nil {
			goSilent()
			toJobLog(line)
			continue
		}
		flusher.Flush()
	}
	scanErr := scanner.Err()
	if scanErr != nil {
		// z.B. Zeile > 1MB: Stream abbrechen, aber sauber melden statt
		// still als "done" zu enden. pr.Close() lässt das Skript per EPIPE sterben.
		s.logf("error", "%s stream read: %v", scriptName, scanErr)
	}
	// Nothing is read after this. The exit state comes from ProcessState below.
	_ = pr.Close()
	_ = cmd.Wait()

	exitOK := cmd.ProcessState != nil && cmd.ProcessState.Success()
	if silent {
		if jobLog != nil {
			if err := jobLog.Close(); err != nil {
				s.logf("error", "%s job log incomplete: %v", scriptName, err)
			}
		}
		s.recordJob(jobID, scriptName, exitOK, jobLogPath)
		s.logf("info", "%s background %s → %s", scriptName, boolStr(exitOK, "ok", "failed"), jobLogPath)
	} else {
		if scanErr != nil {
			_, _ = fmt.Fprintf(w, "event: stream_error\ndata: read error: %v\n\n", scanErr)
		} else if !exitOK && cmd.ProcessState != nil {
			_, _ = fmt.Fprintf(w, "event: stream_error\ndata: exit %d\n\n", cmd.ProcessState.ExitCode())
		}
		_, _ = fmt.Fprintf(w, "event: done\ndata: \n\n")
		flusher.Flush()
		s.logf("info", "%s stream completed", scriptName)
	}
}

// afterLastCR returns what a terminal shows of a line: the text after the last
// carriage return. A progress display rewrites its line that way. In an event
// stream a CR ends a line, so a CR sent as it is cut the line in two for the
// client, and the second part could read as a field or an event of its own.
func afterLastCR(line string) string {
	return line[strings.LastIndexByte(line, '\r')+1:]
}

// ─── Job tracking ─────────────────────────────────────────────────────────────

type Job struct {
	ID           string `json:"id"`
	Script       string `json:"script"`
	ExitOK       bool   `json:"exit_ok"`
	Log          string `json:"log"`
	TS           string `json:"ts"`
	Acknowledged bool   `json:"acknowledged"`
}

func (s *Server) recordJob(jobID, scriptName string, exitOK bool, logFilePath string) {
	statusFile := filepath.Join(jobsDir, "status.json")
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	var jobs []Job
	if data, err := os.ReadFile(statusFile); err == nil {
		if err := json.Unmarshal(data, &jobs); err != nil {
			// The new job has to go somewhere. The file that cannot be read
			// is kept under another name and a new list starts.
			jobs = nil
			broken := statusFile + ".broken"
			if renameErr := os.Rename(statusFile, broken); renameErr != nil {
				s.logf("error", "job list is not readable (%v) and cannot be set aside: %v", err, renameErr)
			} else {
				s.logf("error", "job list is not readable (%v), kept as %s", err, broken)
			}
		}
	}
	jobs = append(jobs, Job{
		ID:     jobID,
		Script: scriptName,
		ExitOK: exitOK,
		Log:    logFilePath,
		TS:     time.Now().Format(time.RFC3339),
	})
	if len(jobs) > maxJobs {
		jobs = jobs[len(jobs)-maxJobs:]
	}
	data, _ := json.Marshal(jobs)
	if err := atomicWrite(statusFile, data); err != nil {
		// The job has run and nobody is waiting for an answer. The log file
		// stays, the list does not name it.
		s.logf("error", "%s: job list not written: %v", jobID, err)
		return
	}
	pruneJobLogs(jobsDir, jobs)
}

// maxJobs is how many finished background jobs the list keeps.
const maxJobs = 100

// pruneJobLogs removes the log files of jobs that are no longer in the list.
// Without it the list stayed at maxJobs while the logs piled up for good.
// Only *.log directly in dir is touched; a log still being written belongs to
// a job that is not recorded yet, so anything younger than a day is left.
func pruneJobLogs(dir string, jobs []Job) {
	keep := map[string]bool{}
	for _, j := range jobs {
		keep[filepath.Base(j.Log)] = true
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || filepath.Ext(name) != ".log" || keep[name] {
			continue
		}
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < 24*time.Hour {
			continue
		}
		// A log that stays is tried again after the next job.
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func (s *Server) allJobs() []Job {
	statusFile := filepath.Join(jobsDir, "status.json")
	data, err := os.ReadFile(statusFile)
	if err != nil {
		return []Job{}
	}
	var jobs []Job
	if json.Unmarshal(data, &jobs) != nil || jobs == nil {
		return []Job{}
	}
	return jobs
}

func (s *Server) pendingJobs() []Job {
	result := []Job{}
	for _, j := range s.allJobs() {
		if !j.Acknowledged {
			result = append(result, j)
		}
	}
	return result
}

// acknowledgeJob marks every job with this id. Without a job list, or without
// such a job in it, there is nothing to mark and the file stays as it is. An
// error means the list could not be read as one or not be written back; a
// file that is no job list is left alone.
func (s *Server) acknowledgeJob(jobID string) error {
	statusFile := filepath.Join(jobsDir, "status.json")
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	data, err := os.ReadFile(statusFile)
	if err != nil {
		return nil
	}
	var jobs []Job
	if err := json.Unmarshal(data, &jobs); err != nil {
		return fmt.Errorf("job list is not readable: %w", err)
	}
	changed := false
	for i := range jobs {
		if jobs[i].ID == jobID && !jobs[i].Acknowledged {
			jobs[i].Acknowledged = true
			changed = true
		}
	}
	if !changed {
		return nil
	}
	updated, _ := json.Marshal(jobs)
	return atomicWrite(statusFile, updated)
}

// atomicWrite writes data next to path and moves it into place, so a reader
// sees the old file or the new one and never half of one.
func atomicWrite(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		// What is left of the attempt is of no use to anyone.
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ─── Notes ────────────────────────────────────────────────────────────────────

func (s *Server) noteSources() map[string]string {
	m := map[string]string{}
	for _, ns := range s.config.Milan.Notes {
		m[ns.ID] = ns.Path
	}
	return m
}

func (s *Server) listNoteSources() []map[string]string {
	var result []map[string]string
	for _, ns := range s.config.Milan.Notes {
		result = append(result, map[string]string{"id": ns.ID, "path": ns.Path})
	}
	return result
}

func (s *Server) handleNotes(w http.ResponseWriter, r *http.Request, p string) {
	trimmed := strings.TrimPrefix(p, "/notes/")
	parts := strings.SplitN(trimmed, "/", 3)
	sourceID, _ := url.PathUnescape(parts[0])
	sources := s.noteSources()
	dir, exists := sources[sourceID]

	// /notes/<source>  — list notes
	if len(parts) == 1 || (len(parts) == 2 && parts[1] == "") {
		if !exists {
			http.Error(w, "Source not found", http.StatusNotFound)
			return
		}
		writeJSON(w, s.listNotes(dir))
		return
	}

	// /notes/<source>/assets/<path>
	if parts[1] == "assets" && len(parts) == 3 {
		assetPath, _ := url.PathUnescape(parts[2])
		s.serveNoteAsset(w, dir, assetPath, exists)
		return
	}

	// /notes/<source>/<file>
	filename, _ := url.PathUnescape(parts[1])
	s.serveNote(w, dir, filename, exists)
}

func (s *Server) listNotes(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var files []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".md", ".html":
			files = append(files, e.Name())
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return strings.ToLower(files[i]) < strings.ToLower(files[j])
	})
	return files
}

var (
	// A note's file name: letters and digits of any script, with combining
	// marks because macOS hands out decomposed names ("u" plus diaeresis). It
	// may not start with a dot, like the listing, which hides such files.
	safeFilenameRE = regexp.MustCompile(`\A[\p{L}\p{N}_][\p{L}\p{N}\p{M}_. -]*\z`)
	// An image or style sheet of the source. Its name may not start with a
	// dot either.
	safeAssetRE = regexp.MustCompile(`\A(images|css)/[\w -][\w. -]*\z`)
	// A rendered album (album-kit) is a folder per album inside the source:
	// <album>/albums/<slug>/<file>. Letters beyond ASCII are allowed in the two
	// names a person chose; no part may start with a dot, so neither ".." nor
	// a hidden file gets through.
	safeAlbumAssetRE = regexp.MustCompile(`\A[\p{L}\p{N}_ -][\p{L}\p{N}\p{M}_. -]*/albums/[\p{L}\p{N}_ -][\p{L}\p{N}\p{M}_. -]*/[\w-][\w. -]*\z`)
)

func (s *Server) serveNote(w http.ResponseWriter, dir, filename string, sourceExists bool) {
	if !sourceExists {
		http.Error(w, "Source not found", http.StatusNotFound)
		return
	}
	name := filepath.Base(filename)
	if !safeFilenameRE.MatchString(name) {
		http.Error(w, "Invalid filename", http.StatusBadRequest)
		return
	}
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "Note not found", http.StatusNotFound)
		return
	}
	ext := strings.ToLower(filepath.Ext(name))
	var html string
	switch ext {
	case ".md":
		md := string(raw)
		if idx := strings.Index(md, "%%%END"); idx >= 0 {
			md = strings.TrimSpace(md[idx+6:])
		}
		// Same environment as the scripts, and apex looked up on their PATH:
		// under launchd milan's own PATH is short, and a renderer installed
		// where script_env points was "not found".
		cmd := exec.Command(lookPathIn(s.env, "apex"), "--mode", "gfm")
		cmd.Env = s.env
		cmd.Stdin = strings.NewReader(md)
		out, err := cmd.Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				s.logf("warn", "apex failed on %s: %s", name, strings.TrimSpace(string(exit.Stderr)))
				http.Error(w, "apex failed to render this note", http.StatusInternalServerError)
				return
			}
			http.Error(w, "apex not found — gem install apex", http.StatusServiceUnavailable)
			return
		}
		html = string(out)
	case ".html":
		html = string(raw)
	default:
		http.Error(w, "Unsupported format", http.StatusUnsupportedMediaType)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, html)
}

func (s *Server) serveNoteAsset(w http.ResponseWriter, dir, assetPath string, sourceExists bool) {
	if !sourceExists {
		http.Error(w, "Source not found", http.StatusNotFound)
		return
	}
	if !safeAssetRE.MatchString(assetPath) && !safeAlbumAssetRE.MatchString(assetPath) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	data, err := os.ReadFile(filepath.Join(dir, assetPath))
	if err != nil {
		http.Error(w, "Asset not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", mimeForExt(filepath.Ext(assetPath)))
	_, _ = w.Write(data)
}

func mimeForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".svg":
		return "image/svg+xml"
	case ".webp":
		return "image/webp"
	case ".heic", ".heif":
		return "image/heic"
	case ".avif":
		return "image/avif"
	case ".css":
		return "text/css"
	// Album attachments. Without a type of their own the browser downloads
	// them instead of showing them, which defeats a link meant for looking.
	case ".pdf":
		return "application/pdf"
	case ".txt", ".md", ".markdown":
		return "text/plain; charset=utf-8"
	case ".mp4", ".m4v":
		return "video/mp4"
	case ".mov":
		return "video/quicktime"
	default:
		return "application/octet-stream"
	}
}

// ─── Cron ─────────────────────────────────────────────────────────────────────

func (s *Server) startCron() {
	var cronScript string
	for _, ext := range scriptExtensions {
		path := filepath.Join(s.config.Milan.ScriptsDir, "cron-runner"+ext)
		if isScriptFile(path, ext) {
			cronScript = path
			break
		}
	}
	if cronScript == "" {
		return
	}
	interval := time.Duration(s.config.Milan.CronInterval) * time.Second
	s.logf("info", "Cron: every %v via %s", interval, filepath.Base(cronScript))
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			args := buildCmd(cronScript, "")
			// Timeout = Intervall: ein hängender Runner blockiert sonst
			// alle folgenden Ticks für immer.
			ctx, cancel := context.WithTimeout(context.Background(), interval)
			cmd := exec.CommandContext(ctx, args[0], args[1:]...)
			cmd.Env = s.env
			cmd.WaitDelay = 5 * time.Second
			ownGroup(cmd)
			if err := runTracked(cmd); ctx.Err() == context.DeadlineExceeded {
				s.logf("warn", "cron run timed out after %v", interval)
			} else if err != nil {
				s.logf("warn", "cron run failed: %v", err)
			}
			cancel()
		}
	}()
}

// ─── Logging ─────────────────────────────────────────────────────────────────

func (s *Server) logf(level, format string, args ...any) {
	ts := time.Now().Format("15:04:05")
	msg := fmt.Sprintf(format, args...)
	fmt.Printf("[%s] %-5s %s\n", ts, strings.ToUpper(level), msg)
}

// ─── Code signature ──────────────────────────────────────────────────────────

// signatureWarning reports a macOS build whose code signature is ad-hoc (what a
// bare `go build` produces) or missing. The grants macOS and Little Snitch tie
// to milan's code identity — Local Network access above all — do not carry
// over to such a binary. macOS may then deny without asking: on 2026-09-28 every
// LAN address failed with "no route to host" from scripts while internet and
// ping kept working, which took half an hour to trace back to the build.
// Empty when the signature is stable or the check does not apply.
func signatureWarning() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	out, _ := exec.Command("codesign", "-dv", exe).CombinedOutput()
	switch s := string(out); {
	case strings.Contains(s, "Signature=adhoc"):
		return "ad-hoc signed build: macOS may deny LAN access to scripts; sign with a stable identity (build.sh)"
	case strings.Contains(s, "not signed at all"):
		return "unsigned build: macOS may deny LAN access to scripts; sign with a stable identity (build.sh)"
	}
	return ""
}

// ─── HTTP helper ─────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// The reply is on its way to the client; if the client is gone there is nobody to tell.
	_ = json.NewEncoder(w).Encode(v)
}

// ─── serve (internal) ────────────────────────────────────────────────────────

func serve() {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Fatal:", err)
		os.Exit(1)
	}

	srv := &Server{config: cfg, startedAt: time.Now()}
	home, _ := os.UserHomeDir()
	srv.env = buildScriptEnv(os.Environ(), cfg.Milan.ScriptEnv, home, runtime.GOOS)

	// Bind before anything else claims to be running. A second `serve` on a
	// busy port used to write its own pid into the pidfile first and then exit,
	// after which `milan status` said "not running" about the milan that was.
	// Before the banner too: launchd retries a failed start every ten seconds,
	// and a milan started by hand next to the agent once filled the log with
	// 12,848 banners in two days. A failed start is now one line.
	ln, err := net.Listen("tcp", cfg.listenAddr())
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] ERROR Server error: %v\n", time.Now().Format("15:04:05"), err)
		os.Exit(1)
	}

	fmt.Printf("\033[36m\n")
	fmt.Printf("╔═══════════════════════════════════════╗\n")
	fmt.Printf("║          Milan v%-22s║\n", version)
	fmt.Printf("║    Minimalist Script Executor         ║\n")
	fmt.Printf("╚═══════════════════════════════════════╝\n")
	fmt.Printf("\033[0m\n")
	fmt.Printf("Listen:      %s\n", cfg.listenAddr())
	fmt.Printf("Scripts:     %s\n", cfg.Milan.ScriptsDir)
	fmt.Printf("Allowed IPs: %s\n", strings.Join(cfg.Milan.AllowedIPs, ", "))
	fmt.Printf("Ruby:        %s\n", rubyBin())
	fmt.Printf("Script env:  %s\n", describeScriptEnv(cfg.Milan.ScriptEnv, srv.env))
	if srv.signWarning = signatureWarning(); srv.signWarning != "" {
		fmt.Printf("\033[33mWARNING:     %s\033[0m\n", srv.signWarning)
	}
	fmt.Println(strings.Repeat("─", 40))

	srv.startCron()

	// Claim the pidfile here, not only in start(). Under launchd, `serve` is
	// what runs — nothing calls start() — and without this `milan status` would
	// report "not running" while milan is happily serving. A misleading status
	// is worse than none.
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		srv.logf("warn", "pid file not written, `milan status` and `milan stop` will not find this milan: %v", err)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		stopRunning()
		removePidFileIf(os.Getpid())
		fmt.Println("\nMilan stopped.")
		os.Exit(0)
	}()

	if err := http.Serve(ln, srv); err != nil {
		fmt.Fprintln(os.Stderr, "Server error:", err)
		os.Exit(1)
	}
}

// ─── Control commands ────────────────────────────────────────────────────────

// launchdLabel is the LaunchAgent that owns milan when it is installed as one
// (scripts/rhsev.milan.plist).
const launchdLabel = "rhsev.milan"

// launchdJobLoaded reports whether that agent is loaded in this GUI domain,
// whichever binary it runs. Enough to explain a busy port, not to act on.
func launchdJobLoaded() bool {
	return exec.Command("launchctl", "print", launchdTarget()).Run() == nil
}

// managedByLaunchd reports whether this binary is the one that agent runs.
// It matters because launchd undoes every stop within the second: stop and
// restart are then not ours to issue, and pretending otherwise leaves the user
// with "Stopped." followed by "Port 8080 in use". The label alone is not
// enough: every other milan on the machine (a second checkout, a build in
// dist/, a test instance) would take the agent for itself, refuse to stop, and
// on restart kickstart the live one instead.
func managedByLaunchd() bool {
	out, err := exec.Command("launchctl", "print", launchdTarget()).Output()
	if err != nil {
		return false
	}
	self, _ := os.Executable()
	return isLaunchdProgram(string(out), self)
}

// isLaunchdProgram decides from `launchctl print` output whether self is the
// agent's program, comparing files rather than spellings so that a call
// through the ~/bin symlink still counts. Output it cannot read keeps the
// label's answer: wrongly claiming the agent costs a hint, wrongly disowning
// it costs a stop that launchd undoes.
func isLaunchdProgram(printOut, self string) bool {
	prog := launchdProgram(printOut)
	if prog == "" || self == "" {
		return true
	}
	a, errA := os.Stat(prog)
	b, errB := os.Stat(self)
	if errA != nil || errB != nil {
		return false
	}
	return os.SameFile(a, b)
}

// launchdProgram returns the job's program path: the top-level `program = …`
// line, one tab deep. Nested dictionaries sit deeper and are skipped.
func launchdProgram(printOut string) string {
	for _, line := range strings.Split(printOut, "\n") {
		if v, ok := strings.CutPrefix(line, "\tprogram = "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func launchdTarget() string {
	return fmt.Sprintf("gui/%d/%s", os.Getuid(), launchdLabel)
}

// removePidFileIf drops the pid file only while it still names the process we
// mean to forget. Under a restarting supervisor a successor may already have
// written its own pid there, and removing that one leaves a healthy milan
// invisible to status and stop while the port stays busy for start.
func removePidFileIf(pid int) {
	data, err := os.ReadFile(pidFile)
	if err == nil {
		if cur, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && cur != pid {
			return
		}
	}
	// A pid file that stays names a process that is gone, which isRunning checks.
	_ = os.Remove(pidFile)
}

func isRunning() (int, bool) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return 0, false
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return 0, false
	}
	return pid, true
}

func portInUse(cfg *Config) bool {
	ln, err := net.Listen("tcp", cfg.listenAddr())
	if err != nil {
		return true
	}
	_ = ln.Close()
	return false
}

var dylanURL = func() string {
	if u := os.Getenv("DYLAN_URL"); u != "" {
		return u
	}
	return "http://dy.lan/whoami"
}()

// localHostName is the machine's Bonjour name on macOS and the short host
// name elsewhere (scutil does not exist there); a var so tests can stand in.
var localHostName = func() (string, error) {
	if runtime.GOOS != "darwin" {
		h, err := os.Hostname()
		short, _, _ := strings.Cut(h, ".")
		return short, err
	}
	out, err := exec.Command("scutil", "--get", "LocalHostName").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ownName is the agent name milan claims at Dylan: `name` from config.yaml,
// else the LocalHostName. The latter is lower-cased — macOS reports "Mini"
// where Dylan's agents are keyed "mini", and Bonjour names ignore case anyway.
func ownName() (string, error) {
	if cfg, err := loadConfig(); err == nil && cfg.Milan.Name != "" {
		return cfg.Milan.Name, nil
	}
	name, err := localHostName()
	if err != nil {
		return "", fmt.Errorf("no name in config.yaml and no host name: %w", err)
	}
	if name == "" {
		return "", errors.New("no name in config.yaml and LocalHostName is empty")
	}
	return strings.ToLower(name), nil
}

// whoamiURL adds the claimed name to the Dylan URL. Going through url.Parse
// keeps a DYLAN_URL that already carries a query intact.
func whoamiURL(raw, name string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("name", name)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func checkIdentity() (string, bool) {
	fmt.Print("Checking identity with Dylan... ")

	// Dylan used to infer the agent from the source address alone. Behind NAT
	// that is the router's address: the MacBook, bridged over the mini's
	// Thunderbolt link, arrived as 192.168.1.118 and was told "you are mini".
	// So milan states who it is, and Dylan confirms or refuses the claim.
	name, err := ownName()
	if err != nil {
		fmt.Printf("FAILED (cannot determine own name: %v)\n", err)
		return "", false
	}
	target, err := whoamiURL(dylanURL, name)
	if err != nil {
		fmt.Printf("FAILED (bad Dylan URL %q: %v)\n", dylanURL, err)
		return "", false
	}

	// Retry once. The *first* outbound connection of a freshly started milan
	// regularly needs longer than the 3 s budget, while every attempt after it
	// answers in milliseconds — reproduced 2026-08-01 with a warm DNS cache, so
	// it is not name resolution. Most likely Little Snitch verifying the code
	// identity of an ad-hoc-signed 10 MB binary and caching its verdict.
	//
	// Whatever the cause, the symptom was that `milan start` had to be run
	// twice, which quietly trained everyone to reach for --standalone — giving
	// up the identity check to work around a first-connection delay.
	client := &http.Client{Timeout: 3 * time.Second}
	var resp *http.Response
	for attempt := 1; ; attempt++ {
		resp, err = client.Get(target)
		if err == nil || attempt == identityAttempts {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		fmt.Printf("FAILED after %d attempts (%v)\n", identityAttempts, err)
		return "", false
	}
	// The body is read to the end below; a failed Close loses nothing.
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	identity := strings.TrimSpace(string(body))
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("REJECTED (HTTP %d)\nDylan says: %s\n", resp.StatusCode, identity)
		return "", false
	}
	fields := strings.Fields(identity)
	if len(fields) == 0 {
		fmt.Println("FAILED (empty response from Dylan)")
		return "", false
	}
	// Dylan refuses a wrong claim itself (409). Checked here as well, so milan
	// never runs under a name it did not claim — whatever answered the URL.
	if fields[0] != name {
		fmt.Printf("MISMATCH - Dylan identifies this host as %s, expected %s\n", fields[0], name)
		return "", false
	}
	fmt.Printf("OK - I am %s\n", identity)
	return fields[0], true
}

// start launches the daemon. It exits non-zero on every failure — anything
// driving milan (twin's Cmd hook, launchd, a script) has no other way to tell
// that it did not come up. Every path here used to `return` silently, so a
// failed start looked exactly like a good one: on 2026-07-30 Little Snitch
// blocked a freshly synced binary, the identity check timed out, milan stayed
// down, and the deploying tool reported success.
//
// "Already running" stays exit 0 on purpose: `start` is meant to be safe to
// call twice, and the post-condition (a running milan) holds.
func start(standalone bool) {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
	if pid, ok := isRunning(); ok {
		fmt.Printf("Milan already running (PID %d)\n", pid)
		return
	}
	if portInUse(cfg) {
		fmt.Printf("Address %s in use — cannot start\n", cfg.listenAddr())
		if launchdJobLoaded() {
			fmt.Printf("Milan runs under launchd (%s) and is most likely already serving.\n", launchdTarget())
			fmt.Printf("  restart:  launchctl kickstart -k %s\n", launchdTarget())
		}
		os.Exit(1)
	}

	if !standalone {
		if _, ok := checkIdentity(); !ok {
			os.Exit(1)
		}
	}

	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)

	// Einfache Rotation: ab 10MB zur Seite legen (eine Generation genügt)
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 10<<20 {
		// Without the rotation the log keeps growing in the same file.
		_ = os.Rename(logPath, logPath+".old")
	}

	logF, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Println("Cannot open log file:", err)
		os.Exit(1)
	}
	// The child holds its own handle to the log.
	defer func() { _ = logF.Close() }()

	cmd := exec.Command(exe, "serve")
	cmd.Dir = base
	cmd.Stdout = logF
	cmd.Stderr = logF
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		fmt.Println("Failed to start:", err)
		os.Exit(1)
	}

	pid := cmd.Process.Pid
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)), 0o644); err != nil {
		// serve writes the file as well and logs its own failure. Said
		// here too, because this is the terminal someone is looking at.
		fmt.Printf("Warning: pid file not written, `milan status` and `milan stop` will not find PID %d: %v\n", pid, err)
	}

	// Poll /health
	client := &http.Client{Timeout: time.Second}
	healthURL := cfg.controlURL("/health")
	for i := 0; i < 8; i++ {
		time.Sleep(500 * time.Millisecond)
		if proc, err := os.FindProcess(pid); err == nil {
			if err := proc.Signal(syscall.Signal(0)); err != nil {
				fmt.Printf("Failed to start Milan — process exited early, check %s\n", logPath)
				_ = os.Remove(pidFile)
				os.Exit(1)
			}
		}
		if resp, err := client.Get(healthURL); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				fmt.Printf("Milan started (PID %d)\n", pid)
				return
			}
		}
	}

	if _, ok := isRunning(); ok {
		fmt.Printf("Milan started (PID %d) — port not yet responding\n", pid)
	} else {
		fmt.Printf("Failed to start Milan — check %s\n", logPath)
		_ = os.Remove(pidFile)
		os.Exit(1)
	}
}

// Under launchd a hand-rolled stop is undone within the second, and the
// successor's pid file is what our own cleanup would delete. So say what is
// going on and name the command that actually works, rather than reporting
// "Stopped." about a process that is already back.
func stop() {
	if managedByLaunchd() {
		fmt.Printf("Milan runs under launchd (%s) — a stop here comes straight back.\n", launchdTarget())
		fmt.Printf("  restart:  launchctl kickstart -k %s\n", launchdTarget())
		fmt.Printf("  stop:     launchctl bootout %s\n", launchdTarget())
		os.Exit(1)
	}

	pid, ok := isRunning()
	if !ok {
		fmt.Println("Milan not running")
		_ = os.Remove(pidFile)
		return
	}
	fmt.Printf("Stopping Milan (PID %d)...\n", pid)
	proc, _ := os.FindProcess(pid)
	// A process that has ended in the meantime is stopped. Any other error,
	// such as a milan of another user, means it is still running.
	if err := proc.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		fmt.Printf("Cannot stop Milan (PID %d): %v\n", pid, err)
		os.Exit(1)
	}
	stopped := false
	for i := 0; i < 5; i++ {
		time.Sleep(time.Second)
		if _, ok := isRunning(); !ok {
			stopped = true
			break
		}
	}
	if !stopped {
		if err := proc.Signal(syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
			fmt.Printf("Cannot stop Milan (PID %d): %v\n", pid, err)
			os.Exit(1)
		}
	}
	removePidFileIf(pid)
	fmt.Println("Stopped.")
}

// A restart under launchd is a kickstart. Stopping and starting by hand races
// the supervisor: the successor is up before our stop finishes waiting, and the
// pid file it wrote used to be the one we deleted.
//
// launchctl itself reports nothing beyond its own exit status, so the checks
// that `start` performs happen here instead — otherwise a restart would answer
// with a bare success while milan was still down or unable to reach Dylan, and
// that is the failure mode this command exists to make visible.
func restartViaLaunchd(standalone bool) {
	target := launchdTarget()
	cmd := exec.Command("launchctl", "kickstart", "-k", target)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "launchctl kickstart -k %s failed: %v\n", target, err)
		os.Exit(1)
	}
	fmt.Printf("Restarted via launchd (%s)\n", target)

	if !waitForHealth() {
		os.Exit(1)
	}
	if !standalone {
		if _, ok := checkIdentity(); !ok {
			os.Exit(1)
		}
	}
}

// waitForHealth polls the local port until milan answers, the same budget start
// gives a fresh process. Reports the pid it found, so a restart says which
// process it left behind.
func waitForHealth() bool {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Println("Error:", err)
		return false
	}
	client := &http.Client{Timeout: time.Second}
	healthURL := cfg.controlURL("/health")
	for i := 0; i < 8; i++ {
		time.Sleep(500 * time.Millisecond)
		if resp, err := client.Get(healthURL); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				if pid, ok := isRunning(); ok {
					fmt.Printf("Milan serving (PID %d)\n", pid)
				} else {
					fmt.Println("Milan serving")
				}
				return true
			}
		}
	}
	fmt.Printf("Milan is not answering on %s — check %s\n", cfg.listenAddr(), logPath)
	return false
}

func status() {
	pid, ok := isRunning()
	if !ok {
		fmt.Println("Milan not running")
		return
	}
	fmt.Printf("Milan running (PID %d)\n", pid)

	cfg, err := loadConfig()
	if err != nil {
		return
	}
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get(cfg.controlURL("/"))
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	var data map[string]any
	if json.NewDecoder(resp.Body).Decode(&data) != nil {
		return
	}
	// The first question when chasing a connection problem — from the server
	// that answered, not from the config, which may have changed since.
	if listen, _ := data["listen"].(string); listen != "" {
		fmt.Printf("Listen: %s\n", listen)
	}
	fmt.Printf("Uptime: %vs | Requests: %v | Scripts: %v\n",
		data["uptime_seconds"], data["requests"], data["scripts_run"])
	if warning, _ := data["warning"].(string); warning != "" {
		fmt.Printf("WARNING: %s\n", warning)
	}
}

// ─── Utility ─────────────────────────────────────────────────────────────────

func boolStr(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

// ─── Main ────────────────────────────────────────────────────────────────────

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s {start|stop|restart|status|log|whoami|ensure} [--standalone]\n", os.Args[0])
		os.Exit(1)
	}

	cmd := os.Args[1]
	standalone := len(os.Args) > 2 && os.Args[2] == "--standalone"

	switch cmd {
	case "start":
		start(standalone)
	case "stop":
		stop()
	case "restart":
		if managedByLaunchd() {
			restartViaLaunchd(standalone)
		} else {
			stop()
			start(standalone)
		}
	case "status":
		status()
	case "log":
		// Without these two the output of tail went nowhere.
		tail := exec.Command("tail", "-f", logPath)
		tail.Stdout, tail.Stderr = os.Stdout, os.Stderr
		if err := tail.Run(); err != nil {
			// tail has said itself why it ended. Only a tail that did not
			// start has said nothing.
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				fmt.Fprintln(os.Stderr, "Cannot run tail:", err)
			}
			os.Exit(1)
		}
	case "whoami":
		if _, ok := checkIdentity(); !ok {
			os.Exit(1)
		}
	case "ensure":
		ensure()
	case "serve":
		serve()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		os.Exit(1)
	}
}
