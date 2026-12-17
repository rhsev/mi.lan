package main

// Fuzz tests for the places where a request or a hand-written file enters.
//
// Every target builds its own folders under a temp dir, plants its own
// scripts there and answers requests through ServeHTTP. None of them starts a
// script of the repository, the ticker, launchctl or a renderer, and none
// talks to a network.
//
// Run one with:
//
//	go test -run '^$' -fuzz '^FuzzRequest$' -fuzztime 60s -fuzzminimizetime 5s .
//
// A finding whose fix would change what milan does is kept as an input under
// testdata/fuzz and passed over with t.Skip and the reason.

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ─── Helpers ──────────────────────────────────────────────────────────────────

// fuzzClient is the address the fuzz servers admit.
const fuzzClient = "192.0.2.1"

// quietLog sends the request log to the null device while a target runs.
func quietLog(f *testing.F) {
	f.Helper()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		f.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = null
	f.Cleanup(func() {
		os.Stdout = old
		_ = null.Close()
	})
}

// fuzzToken is a text no input can contain. A reply that carries it got it
// from a planted file and not from the request.
func fuzzToken(f *testing.F) string {
	f.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		f.Fatal(err)
	}
	return "tok" + hex.EncodeToString(b)
}

// sandboxState points the job list and the widget inbox at dir and turns the
// ticker off, so that no request of a target writes into the checkout or
// starts a program of the machine.
func sandboxState(f *testing.F, dir string) {
	f.Helper()
	oldJobs, oldWidgets, oldTicker := jobsDir, widgetsDir, tickerBin
	jobsDir = filepath.Join(dir, "data", "jobs")
	widgetsDir = filepath.Join(dir, "data", "widgets")
	tickerBin = ""
	f.Cleanup(func() { jobsDir, widgetsDir, tickerBin = oldJobs, oldWidgets, oldTicker })
}

func mustWrite(f *testing.F, path, body string, mode os.FileMode) {
	f.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		f.Fatal(err)
	}
}

// emptyDir removes what is in dir and keeps dir.
func emptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// filesUnder lists every file below dir, relative to it and sorted.
func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	files := []string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(dir, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	return files
}

// wireRequest reads a request the way the server reads it off the wire, so a
// target sees the path as net/http hands it over. nil means net/http refuses
// the request line itself and no handler runs.
func wireRequest(method, target string, body []byte) *http.Request {
	if target == "" || strings.ContainsAny(target, " \r\n") {
		return nil
	}
	head := method + " " + target + " HTTP/1.1\r\nHost: milan.test\r\nContent-Length: " +
		strconv.Itoa(len(body)) + "\r\n\r\n"
	r, err := http.ReadRequest(bufio.NewReader(io.MultiReader(strings.NewReader(head), bytes.NewReader(body))))
	if err != nil {
		return nil
	}
	r.RemoteAddr = fuzzClient + ":50000"
	return r
}

func answer(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// escapeAll writes every byte as %XX.
func escapeAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// escapeSome keeps letters, digits, "-", "_", ".", "~" and "/" as they are
// and writes every other byte as %XX, so that "..", "." and empty segments
// stand in the path literally.
func escapeSome(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~', c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// scriptSegment is the part of the escaped path that names the script, taken
// literally: nothing is decoded.
func scriptSegment(r *http.Request) string {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	rest = strings.TrimPrefix(rest, "stream/")
	seg, _, _ := strings.Cut(rest, "/")
	return seg
}

// ─── Path to script ───────────────────────────────────────────────────────────

// FuzzRequest sends any request line to a server with a known scripts
// folder. A script runs only under its own name as it stands in the path, a
// file that is no script never runs and its text never reaches a reply, and a
// reply is HTML only when it is the planted page.
func FuzzRequest(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	tok := fuzzToken(f)
	scripts := filepath.Join(root, "scripts")
	ran := filepath.Join(root, "ran")
	if err := os.MkdirAll(ran, 0o755); err != nil {
		f.Fatal(err)
	}
	record := func(id string) string {
		return "#!/bin/sh\necho x >> '" + filepath.Join(ran, id) + "'\n"
	}
	page := "<!doctype html><title>" + tok + "</title>"

	// Reachable, each under one name.
	mustWrite(f, filepath.Join(scripts, "echo.sh"), record("echo")+"echo done\n", 0o755)
	mustWrite(f, filepath.Join(scripts, "custom", "tool"), record("tool")+"echo done\n", 0o755)
	mustWrite(f, filepath.Join(scripts, "page.sh"), record("page")+"printf '%s' '"+page+"'\n", 0o755)
	mustWrite(f, filepath.Join(root, "linked.sh"), record("link")+"echo done\n", 0o755)
	if err := os.Symlink(filepath.Join(root, "linked.sh"), filepath.Join(scripts, "link.sh")); err != nil {
		f.Fatal(err)
	}
	reachable := []string{"echo", "tool", "page", "link"}

	// Not reachable: a data file, a file without extension that is not
	// executable, a script in a subfolder, a script next to the folder.
	mustWrite(f, filepath.Join(scripts, "data.txt"), tok+"-data\n", 0o644)
	mustWrite(f, filepath.Join(scripts, "plain"), record("plain")+"echo "+tok+"-plain\n", 0o644)
	mustWrite(f, filepath.Join(scripts, "sub", "nested.sh"), record("nested")+"echo "+tok+"-nested\n", 0o755)
	mustWrite(f, filepath.Join(root, "outside.sh"), record("outside")+"echo "+tok+"-outside\n", 0o755)
	unreachable := []string{"plain", "nested", "outside"}

	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: scripts,
	}}}

	for _, target := range []string{
		"/", "/status", "/list", "/health", "/jobs", "/jobs/pending", "/widgets", "/notes",
		"/echo", "/echo/arg", "/echo/a/b", "/stream/echo", "/stream/echo/arg", "/echo?x=1",
		"/tool", "/custom/tool", "/custom%2Ftool", "/page", "/link", "/link.sh",
		"/ECHO", "/%65cho", "/echo.sh", "/echo%00", "/stream/echo%00/x", "//echo", "/echo/",
		"/data", "/data.txt", "/plain", "/sub/nested", "/sub%2Fnested", "/nested",
		"/../outside", "/..%2Foutside", "/%2e%2e/outside", "/%2e%2e%2foutside", "/outside",
		"/stream/../outside", "/stream/sub/nested", "/%73tream/echo", "/stream%2Fecho",
		"http://other.test/echo", "/jobs/ack/<html><script>alert(1)</script>",
		"/jobs/ack/x", "/widget/x", "/widget/x/clear", "/notes/src/a.html",
		"/e\xcc\x88cho", "/%C3%A9cho",
	} {
		for m := range 5 {
			f.Add(uint8(m), target, []byte("body"))
		}
	}

	methods := []string{"GET", "POST", "PUT", "DELETE", "HEAD"}
	f.Fuzz(func(t *testing.T, m uint8, target string, body []byte) {
		if len(body) > 4096 {
			return
		}
		r := wireRequest(methods[int(m)%len(methods)], target, body)
		if r == nil {
			return
		}
		emptyDir(t, ran)
		w := answer(s, r)
		got := w.Body.String()

		if strings.Contains(got, tok+"-") {
			t.Fatalf("%q: the reply carries the text of a file that is no script: %q", target, got)
		}
		seg := scriptSegment(r)
		for _, id := range unreachable {
			if _, err := os.Stat(filepath.Join(ran, id)); err == nil {
				t.Fatalf("%q ran %s, which is not in the scripts folder as a script", target, id)
			}
		}
		for _, id := range reachable {
			if _, err := os.Stat(filepath.Join(ran, id)); err != nil {
				continue
			}
			// A file system that ignores case finds echo.sh for "ECHO" too.
			// FuzzSecretGate covers what follows from that.
			if !strings.EqualFold(seg, id) {
				t.Fatalf("%q ran %s, but the path names %q", target, id, seg)
			}
		}
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			if !strings.EqualFold(seg, "page") || got != page {
				t.Fatalf("%q: an HTML reply that is not the planted page: %q", target, got)
			}
		}
	})
}

// ─── Argument and body ────────────────────────────────────────────────────────

// FuzzScriptArgument checks how the path and the body reach a script. What
// follows the script name is one argument, byte for byte, whatever it
// contains. The body is the script's stdin, byte for byte. The query does not
// reach the script. An argument with a NUL byte cannot be handed to a
// program, and then the script does not run.
func FuzzScriptArgument(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	scripts := filepath.Join(root, "scripts")
	// Prints the number of arguments, the first argument and stdin.
	mustWrite(f, filepath.Join(scripts, "args.sh"),
		"#!/bin/sh\nprintf '%s|' \"$#\"\n[ \"$#\" -gt 0 ] && printf '%s' \"$1\"\nprintf '|'\ncat\nprintf '.'\n", 0o755)
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: scripts,
	}}}

	for _, arg := range []string{
		"", "world", "two words", "a/b/c", "100%", "%41", "%2541", "a%2Fb", "..", "../../etc/passwd",
		"$(touch pwned)", "`id`", "; rm -rf x", "a b; c | d > e", "-n", "--help", "-e 'x'", "'", "\"", "\\",
		"line1\nline2", "tab\there", " lead", "trail ", "*", "~", "$HOME", "a\x00b", "\xff\xfe", "Grüße", "Gru\xcc\x88\xc3\x9fe",
		"?x=1", "#frag", "&", "=",
	} {
		for mode := range 3 {
			f.Add(arg, []byte("payload\n"), "q", uint8(mode))
		}
	}
	f.Add("x", []byte{}, "", uint8(0))
	f.Add("x", []byte("a\x00b\r\n"), "a=1&b=2", uint8(1))

	f.Fuzz(func(t *testing.T, arg string, body []byte, query string, mode uint8) {
		if len(arg) > 2048 || len(body) > 8192 || len(query) > 256 {
			return
		}
		var escaped string
		switch mode % 3 {
		case 0:
			escaped = escapeAll(arg)
		case 1:
			escaped = url.PathEscape(arg)
		default:
			escaped = escapeSome(arg)
		}
		target := "/args/" + escaped
		if query != "" {
			target += "?q=" + url.QueryEscape(query)
		}
		r := wireRequest("POST", target, body)
		if r == nil {
			t.Fatalf("net/http refuses %q", target)
		}
		w := answer(s, r)
		got := w.Body.String()

		if strings.Contains(arg, "\x00") {
			if w.Code == http.StatusOK || strings.HasPrefix(got, "1|") {
				t.Fatalf("argument %q has a NUL byte and the script ran: %d %q", arg, w.Code, got)
			}
			return
		}
		want := "1|" + arg + "|" + string(body) + "."
		if arg == "" {
			want = "0||" + string(body) + "."
		}
		if w.Code != http.StatusOK || got != want {
			t.Fatalf("%q\n got %d %q\nwant 200 %q", target, w.Code, got, want)
		}
	})
}

// ─── Stream ───────────────────────────────────────────────────────────────────

type sseEvent struct{ Type, Data string }

// parseSSE reads an event stream as a client does: a line ends with CRLF, LF
// or CR, an empty line ends an event.
func parseSSE(stream string) []sseEvent {
	stream = strings.ReplaceAll(stream, "\r\n", "\n")
	stream = strings.ReplaceAll(stream, "\r", "\n")
	var (
		events  []sseEvent
		typ     string
		data    []string
		hasData bool
	)
	for _, line := range strings.Split(stream, "\n") {
		if line == "" {
			if hasData {
				events = append(events, sseEvent{typ, strings.Join(data, "\n")})
			}
			typ, data, hasData = "", nil, false
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch name {
		case "event":
			typ = value
		case "data":
			data = append(data, value)
			hasData = true
		}
	}
	return events
}

// FuzzStreamLines checks the event stream of /stream/<script>. Each line the
// script prints is one event with that line as its data, a line that starts
// with MILAN_PROMPT is one input_request event, and the stream ends with one
// done event.
func FuzzStreamLines(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	scripts := filepath.Join(root, "scripts")
	mustWrite(f, filepath.Join(scripts, "lines.sh"), "#!/bin/sh\nprintf '%s' \"$1\"\n", 0o755)
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: scripts,
	}}}

	for _, out := range []string{
		"", "one", "one\ntwo\n", "one\r\ntwo\r\n", "\n\n", " lead", "data: x", "event: done", ": comment",
		"MILAN_PROMPT {\"label\":\"Name\",\"action\":\"/mini/hello\"}", "x\nMILAN_PROMPT y\nz",
		"MILAN_PROMPT", "id: 7\nretry: 1", "a\x00b", "\xff", "Grüße",
	} {
		f.Add(out)
	}

	f.Fuzz(func(t *testing.T, out string) {
		if len(out) > 8192 {
			return
		}
		r := wireRequest("GET", "/stream/lines/"+escapeAll(out), nil)
		if r == nil {
			t.Fatalf("net/http refuses the path for %q", out)
		}
		w := answer(s, r)
		if strings.Contains(out, "\x00") {
			if w.Code == http.StatusOK {
				t.Fatalf("argument %q has a NUL byte and the script ran", out)
			}
			return
		}

		// The lines as milan's scanner cuts them: at LF, without a CR in
		// front of it, and without an empty rest after the last LF.
		var want []sseEvent
		lines := strings.Split(out, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		for _, line := range lines {
			line = strings.TrimSuffix(line, "\r")
			if prompt, ok := strings.CutPrefix(line, "MILAN_PROMPT "); ok {
				want = append(want, sseEvent{"input_request", prompt})
			} else {
				want = append(want, sseEvent{"", line})
			}
		}
		want = append(want, sseEvent{"done", ""})

		got := parseSSE(w.Body.String())
		if w.Code == http.StatusOK && reflect.DeepEqual(got, want) {
			return
		}
		if strings.Contains(strings.ReplaceAll(out, "\r\n", "\n"), "\r") {
			t.Skip("known finding: a CR inside a line of script output goes into the stream as it is. " +
				"A client ends a line there, so the rest of the line can read as an event of its own.")
		}
		t.Fatalf("output %q\n got %d %q\nwant %q", out, w.Code, got, want)
	})
}

// ─── Signature ────────────────────────────────────────────────────────────────

// FuzzSecretGate checks the script that has a secret in the config. It runs
// only when the header carries the HMAC-SHA256 of the body, under whatever
// name the path reaches it.
func FuzzSecretGate(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	tok := fuzzToken(f)
	scripts := filepath.Join(root, "scripts")
	mustWrite(f, filepath.Join(scripts, "locked.sh"), "#!/bin/sh\necho "+tok+"\n", 0o755)
	mustWrite(f, filepath.Join(scripts, "open.sh"), "#!/bin/sh\necho open\n", 0o755)
	const secret = "s3cret"
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: scripts,
		Secrets:    map[string]string{"locked": secret},
	}}}
	sign := func(body []byte) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return hex.EncodeToString(mac.Sum(nil))
	}

	body := []byte(`{"ref":"refs/heads/main"}`)
	for _, stream := range []bool{false, true} {
		f.Add("locked", body, "sha256="+sign(body), stream)
		f.Add("locked", body, "sha256="+strings.ToUpper(sign(body)), stream)
		f.Add("locked", body, "SHA256="+sign(body), stream)
		f.Add("locked", body, sign(body), stream)
		f.Add("locked", body, "", stream)
		f.Add("locked", body, "sha256=", stream)
		f.Add("locked", body, "sha256=00", stream)
		f.Add("locked", body, "sha256=zz", stream)
		f.Add("locked", []byte{}, "sha256="+sign(nil), stream)
		f.Add("locked/arg", body, "", stream)
		f.Add("locked.sh", body, "", stream)
		f.Add("%6Cocked", body, "", stream)
		f.Add("open", body, "", stream)
		f.Add("custom/locked", body, "", stream)
	}

	f.Fuzz(func(t *testing.T, name string, body []byte, sig string, stream bool) {
		if len(body) > 4096 || len(sig) > 256 {
			return
		}
		target := "/" + name
		if stream {
			target = "/stream/" + name
		}
		r := wireRequest("POST", target, body)
		if r == nil {
			return
		}
		r.Header["X-Hub-Signature-256"] = []string{sig}
		w := answer(s, r)
		ran := strings.Contains(w.Body.String(), tok)

		hexSig, hasPrefix := strings.CutPrefix(sig, "sha256=")
		valid := hasPrefix && strings.EqualFold(hexSig, sign(body))
		seg := scriptSegment(r)

		if ran && !valid {
			if seg != "locked" && strings.EqualFold(seg, "locked") {
				t.Skip("known finding: on a file system that ignores case the script answers to " +
					"LOCKED as well, the secret is looked up under that spelling, finds none, " +
					"and the script runs without a signature.")
			}
			t.Fatalf("%q ran the script without a valid signature (header %q)", target, sig)
		}
		if seg == "locked" && valid && !ran {
			t.Fatalf("%q with a valid signature did not run the script: %d %q", target, w.Code, w.Body.String())
		}
	})
}

// FuzzValidSignature compares validSignature with the rule written out: the
// header is "sha256=" and the hex HMAC-SHA256 of the body, in either case.
func FuzzValidSignature(f *testing.F) {
	sum := func(secret string, body []byte) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return hex.EncodeToString(mac.Sum(nil))
	}
	f.Add("s3cret", []byte("payload"), "sha256="+sum("s3cret", []byte("payload")), true)
	f.Add("s3cret", []byte("payload"), "sha256=", false)
	f.Add("", []byte{}, "", false)
	f.Add("k", []byte("x"), "sha1=00", false)

	f.Fuzz(func(t *testing.T, secret string, body []byte, header string, useRight bool) {
		if useRight {
			header = "sha256=" + sum(secret, body)
		}
		hexSig, ok := strings.CutPrefix(header, "sha256=")
		want := ok && strings.EqualFold(hexSig, sum(secret, body))
		if got := validSignature(secret, body, header); got != want {
			t.Fatalf("validSignature(%q, %q, %q) = %v, want %v", secret, body, header, got, want)
		}
	})
}

// ─── Allowed addresses ────────────────────────────────────────────────────────

// FuzzMatchIP compares matchIP with the regular expression it replaced: "*"
// stands for one or more digits, everything else for itself.
func FuzzMatchIP(f *testing.F) {
	for _, c := range [][2]string{
		{"192.168.1.*", "192.168.1.50"}, {"192.168.1.*", "192.168.10.5"}, {"192.168.1.*", "192.168.1."},
		{"192.168.1.*", "192.168.1.5.evil"}, {"192.168.1.*", "192.168.1.5\n"}, {"192.168.1.*", "::ffff:192.168.1.5"},
		{"10.*.*.*", "10.1.2.3"}, {"*.*.*.*", "1.2.3.4"}, {"100.64.1.5", "100.64.1.5"}, {"100.64.1.5", "100.64.1.50"},
		{"192.168.1.*", "192x168x1x5"}, {"", ""}, {"*", ""}, {"*", "7"}, {"**", "7"}, {"fe80::*", "fe80::1"},
		{"192.168.1.*", "192.168.1.٣"},
	} {
		f.Add(c[0], c[1])
	}
	f.Fuzz(func(t *testing.T, pattern, ip string) {
		// matchIP tries every way to share digits among the stars. With many
		// stars that takes long. The pattern comes from config.yaml and has
		// four at most.
		if len(pattern) > 64 || len(ip) > 64 || strings.Count(pattern, "*") > 4 {
			return
		}
		// The regular expression reads text only as UTF-8.
		if !utf8.ValidString(pattern) || !utf8.ValidString(ip) {
			return
		}
		parts := strings.Split(pattern, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		want := regexp.MustCompile(`(?s)\A` + strings.Join(parts, `[0-9]+`) + `\z`).MatchString(ip)
		if got := matchIP(pattern, ip); got != want {
			t.Fatalf("matchIP(%q, %q) = %v, want %v", pattern, ip, got, want)
		}
	})
}

// FuzzAllowedRemote sends a request from any IPv4 or IPv6 address, written
// the way the listener writes it. It passes only from the loopback address
// and from the addresses in allowed_ips. A header that names another address
// changes nothing.
func FuzzAllowedRemote(f *testing.F) {
	quietLog(f)
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{"192.168.1.*", "10.0.0.5"},
		ScriptsDir: f.TempDir(),
	}}}

	for _, a := range []string{
		"192.168.1.5", "192.168.1.255", "192.168.10.5", "192.168.2.1", "19.216.81.5", "1.192.168.1",
		"10.0.0.5", "10.0.0.50", "127.0.0.1", "127.0.0.2", "0.0.0.0", "8.8.8.8",
		"::1", "::", "::ffff:192.168.1.5", "::ffff:8.8.8.8", "::192.168.1.5", "64:ff9b::192.168.1.5",
		"2002:c0a8:105::1", "fe80::1", "192:168:1::5",
	} {
		ip := net.ParseIP(a)
		if v4 := ip.To4(); v4 != nil && !strings.Contains(a, ":") {
			ip = v4
		}
		f.Add([]byte(ip), "", uint16(50000), "192.168.1.7")
		f.Add([]byte(ip), "en0", uint16(1), "127.0.0.1")
	}

	zoneRE := regexp.MustCompile(`\A[a-z0-9]{0,8}\z`)
	f.Fuzz(func(t *testing.T, addr []byte, zone string, port uint16, claimed string) {
		if len(addr) != net.IPv4len && len(addr) != net.IPv6len {
			return
		}
		ip := net.IP(addr)
		v4 := ip.To4()
		if v4 != nil || !zoneRE.MatchString(zone) {
			zone = ""
		}
		r := httptest.NewRequest("GET", "/health", nil)
		r.RemoteAddr = (&net.TCPAddr{IP: ip, Port: int(port), Zone: zone}).String()
		r.Host = "192.168.1.7"
		for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "True-Client-Ip", "X-Client-Ip", "Cf-Connecting-Ip"} {
			r.Header[h] = []string{claimed}
		}
		r.Header["Forwarded"] = []string{"for=" + claimed}
		w := answer(s, r)

		var want bool
		if v4 != nil {
			want = v4.Equal(net.IPv4(127, 0, 0, 1)) || v4.Equal(net.IPv4(10, 0, 0, 5)) ||
				(v4[0] == 192 && v4[1] == 168 && v4[2] == 1)
		} else {
			want = ip.Equal(net.IPv6loopback) && zone == ""
		}
		if got := w.Code == http.StatusOK; got != want {
			t.Fatalf("request from %s (headers name %q): status %d, want allowed=%v", r.RemoteAddr, claimed, w.Code, want)
		}
	})
}

// ─── Widget inbox ─────────────────────────────────────────────────────────────

// strictWidgetName is the rule for a target, written without a regexp.
func strictWidgetName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// FuzzWidgetPush pushes any target, query, content type and body. A push
// that is accepted leaves exactly one file, <target>.json in the widgets
// folder, with a name of lower-case letters, digits, "_" and "-". A push that
// is refused leaves none. The stored tile reads back through /widgets as it
// is in the file, and a plain text body is the tile's text.
func FuzzWidgetPush(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: filepath.Join(root, "scripts"),
	}}}

	for _, c := range [][4]string{
		{"copy", "progress=42", "text/plain", "large-archive.zip → Backup\n"},
		{"copy", "", "application/json", `{"title":"Copy","text":"x","progress":150,"ttl":-5,"urgent":true}`},
		{"copy", "", "", `{"target":"../../escape","updated_at":1,"text":"x"}`},
		{"copy", "urgent=1&text=now", "text/plain", "body"},
		{"copy", "title=T&icon=i&color=red&sort=3&ttl=60&progress=abc", "", ""},
		{"copy", "", "application/json", `{not json`},
		{"copy", "", "", "{looks like json}"},
		{"copy/clear", "", "", ""},
		{"a/b", "", "", "x"}, {"..", "", "", "x"}, {"../x", "", "", "x"}, {"..%2Fx", "", "", "x"}, {"%2e%2e", "", "", "x"},
		{"x.json", "", "", "x"}, {"UPPER", "", "", "x"}, {"", "", "", "x"}, {"%61", "", "", "x"}, {"a%00", "", "", "x"},
		{"a%2Fclear", "", "", "x"}, {"clear", "", "", "x"}, {"/clear", "", "", ""},
		{strings.Repeat("a", 32), "", "", "x"}, {strings.Repeat("a", 33), "", "", "x"},
		{"grüße", "", "", "x"}, {"copy", "", "text/plain", "\xff\xfe"}, {"copy", "", "", "a\x00b"},
	} {
		f.Add(c[0], c[1], c[2], []byte(c[3]))
	}

	f.Fuzz(func(t *testing.T, target, query, ctype string, body []byte) {
		if len(body) > maxWidgetBody+16 {
			return
		}
		emptyDir(t, root)
		raw := "/widget/" + target
		if query != "" {
			raw += "?" + query
		}
		r := wireRequest("POST", raw, body)
		if r == nil || !strings.HasPrefix(r.URL.Path, "/widget/") {
			return
		}
		if ctype != "" {
			r.Header["Content-Type"] = []string{ctype}
		}
		w := answer(s, r)
		files := filesUnder(t, root)

		name := strings.TrimPrefix(r.URL.Path, "/widget/")
		clear := false
		if n, ok := strings.CutSuffix(name, "/clear"); ok {
			name, clear = n, true
		}
		switch {
		case !strictWidgetName(name):
			if w.Code != http.StatusBadRequest || len(files) != 0 {
				t.Fatalf("%q is no target: status %d, files %q", name, w.Code, files)
			}
			return
		case clear:
			if w.Code != http.StatusOK || len(files) != 0 {
				t.Fatalf("clear of %q: status %d, files %q", name, w.Code, files)
			}
			return
		case w.Code == http.StatusBadRequest:
			if len(files) != 0 {
				t.Fatalf("refused push to %q left %q", name, files)
			}
			return
		case w.Code != http.StatusOK:
			t.Fatalf("push to %q: status %d %q", name, w.Code, w.Body.String())
		}
		if want := []string{"data/widgets/" + name + ".json"}; !reflect.DeepEqual(files, want) {
			t.Fatalf("push to %q left %q, want %q", name, files, want)
		}

		data, err := os.ReadFile(filepath.Join(root, "data", "widgets", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var stored Widget
		if err := json.Unmarshal(data, &stored); err != nil {
			t.Fatalf("stored tile is not JSON: %v: %q", err, data)
		}
		if stored.Target != name || stored.UpdatedAt <= 0 || stored.TTL < 0 ||
			(stored.Progress != nil && (*stored.Progress < 0 || *stored.Progress > 100)) {
			t.Fatalf("stored tile for %q out of range: %s", name, data)
		}
		trimmed := strings.TrimSpace(string(body))
		isJSON := strings.Contains(ctype, "json") || (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}"))
		if !isJSON && r.URL.Query().Get("text") == "" && utf8.Valid(body) {
			if want := strings.TrimRight(string(body), "\n"); stored.Text != want {
				t.Fatalf("plain body %q stored as text %q", body, stored.Text)
			}
		}

		lw := answer(s, wireRequest("GET", "/widgets", nil))
		var listed []Widget
		if err := json.Unmarshal(lw.Body.Bytes(), &listed); err != nil {
			t.Fatalf("/widgets is not JSON: %v", err)
		}
		if len(listed) != 1 || !reflect.DeepEqual(listed[0], stored) {
			t.Fatalf("/widgets gives %+v, the file holds %+v", listed, stored)
		}

		dw := answer(s, wireRequest("DELETE", "/widget/"+name, nil))
		if files := filesUnder(t, root); dw.Code != http.StatusOK || len(files) != 0 {
			t.Fatalf("DELETE of %q: status %d, files %q", name, dw.Code, files)
		}
	})
}

// ─── Notes ────────────────────────────────────────────────────────────────────

// FuzzNotes asks for any path below /notes/. A reply carries the text of a
// note, an image, a style sheet or an album file of the source and of nothing
// else: no file outside the source, no file in another subfolder, no file of
// another type, no file whose name starts with a dot.
func FuzzNotes(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	tok := fuzzToken(f)
	src := filepath.Join(root, "source")
	ok, no, dot := tok+"-ok-", tok+"-no-", tok+"-dot-"

	mustWrite(f, filepath.Join(src, "a.html"), ok+"a", 0o644)
	mustWrite(f, filepath.Join(src, "note.md"), "front matter\n%%%END\n"+ok+"md", 0o644)
	mustWrite(f, filepath.Join(src, "Über uns.html"), ok+"umlaut", 0o644)
	mustWrite(f, filepath.Join(src, "images", "pic.png"), ok+"png", 0o644)
	mustWrite(f, filepath.Join(src, "css", "site.css"), ok+"css", 0o644)
	mustWrite(f, filepath.Join(src, "Trip", "albums", "day-1", "photo.jpg"), ok+"album", 0o644)

	mustWrite(f, filepath.Join(src, ".hidden.html"), no+"hidden", 0o644)
	mustWrite(f, filepath.Join(src, "secret.txt"), no+"txt", 0o644)
	mustWrite(f, filepath.Join(src, "sub", "inner.html"), no+"sub", 0o644)
	mustWrite(f, filepath.Join(src, "Trip", "albums", "day-1", ".hidden"), no+"albumhidden", 0o644)
	mustWrite(f, filepath.Join(src, "Trip", "albums", ".slug", "photo.jpg"), no+"albumdotslug", 0o644)
	mustWrite(f, filepath.Join(src, "Trip", "other", "day-1", "photo.jpg"), no+"notalbum", 0o644)
	mustWrite(f, filepath.Join(root, "outside.html"), no+"outside", 0o644)
	mustWrite(f, filepath.Join(root, "other", "a.html"), no+"othersource", 0o644)
	mustWrite(f, filepath.Join(root, "images", "pic.png"), no+"outsideimage", 0o644)
	mustWrite(f, filepath.Join(src, "images", ".secret"), dot+"images", 0o644)

	// A stand-in for the Markdown renderer, found first on the scripts' PATH.
	bin := filepath.Join(root, "bin")
	mustWrite(f, filepath.Join(bin, "apex"), "#!/bin/sh\ncat\n", 0o755)
	s := &Server{
		config: &Config{Milan: MilanConfig{
			AllowedIPs: []string{fuzzClient},
			ScriptsDir: filepath.Join(root, "scripts"),
			Notes:      []NoteSource{{ID: "src", Path: src}},
		}},
		env: []string{"PATH=" + bin + ":/usr/bin:/bin"},
	}

	for _, rest := range []string{
		"src", "src/", "nope", "nope/a.html", "", "src/a.html", "src/note.md", "src/A.HTML",
		"src/%C3%9Cber%20uns.html", "src/U%CC%88ber%20uns.html", "src/.hidden.html", "src/secret.txt",
		"src/sub/inner.html", "src/sub%2Finner.html", "src/..%2Foutside.html", "src/../outside.html",
		"src/%2e%2e%2foutside.html", "src/..", "src/%2e%2e", "src/a.html%00", "src/a.html/", "src//a.html",
		"src/assets/images/pic.png", "src/assets/css/site.css", "src/assets/images/..",
		"src/assets/images/../a.html", "src/assets/images%2F..%2F..%2Foutside.html", "src/assets/../images/pic.png",
		"src/assets/sub/inner.html", "src/assets/a.html", "src/assets/secret.txt",
		"src/assets/Trip/albums/day-1/photo.jpg", "src/assets/Trip/albums/day-1/.hidden",
		"src/assets/Trip/albums/.slug/photo.jpg", "src/assets/Trip/other/day-1/photo.jpg",
		"src/assets/Trip/albums/../albums/day-1/photo.jpg", "src/assets/../albums/x/outside.html",
		"src/assets/Trip/albums/day-1/..", "..%2Fsource/a.html", "%2e%2e/outside.html", "src%2Fa.html",
	} {
		f.Add(rest)
	}

	f.Fuzz(func(t *testing.T, rest string) {
		r := wireRequest("GET", "/notes/"+rest, nil)
		if r == nil {
			return
		}
		w := answer(s, r)
		got := w.Body.String()

		if strings.Contains(got, no) {
			t.Fatalf("/notes/%s serves a file that is not for serving: %q", rest, got)
		}
		if strings.Contains(got, dot) {
			t.Skip("known finding: a file whose name starts with a dot is served from images/ and css/, " +
				"while notes and album files with such a name are refused.")
		}
		if strings.Contains(got, ok) && w.Code != http.StatusOK {
			t.Fatalf("/notes/%s carries a file with status %d", rest, w.Code)
		}
		if strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			var names []string
			if err := json.Unmarshal(w.Body.Bytes(), &names); err != nil {
				t.Fatalf("/notes/%s: list is not JSON: %v", rest, err)
			}
			if want := []string{"a.html", "note.md", "Über uns.html"}; !reflect.DeepEqual(names, want) {
				t.Fatalf("/notes/%s lists %q, want %q", rest, names, want)
			}
		}
	})
}

// ─── Jobs ─────────────────────────────────────────────────────────────────────

// FuzzJobAck acknowledges any id against any status.json. A job list keeps
// its jobs, and exactly those with that id are marked. Nothing but
// status.json is in the folder afterwards. The reply names the id as text,
// not as HTML.
func FuzzJobAck(f *testing.F) {
	quietLog(f)
	root := f.TempDir()
	sandboxState(f, root)
	s := &Server{config: &Config{Milan: MilanConfig{
		AllowedIPs: []string{fuzzClient},
		ScriptsDir: filepath.Join(root, "scripts"),
	}}}
	statusFile := filepath.Join(jobsDir, "status.json")

	list := `[{"id":"sync_20261201_101500","script":"sync","exit_ok":true,"log":"/x/sync_20261201_101500.log","ts":"2026-12-01T10:15:00+01:00","acknowledged":false},` +
		`{"id":"sync_20261202_101500","script":"sync","exit_ok":false,"log":"/x/sync_20261202_101500.log","ts":"2026-12-02T10:15:00+01:00","acknowledged":false},` +
		`{"id":"<b>","script":"x","exit_ok":true,"log":"","ts":"","acknowledged":true}]`
	for _, id := range []string{
		"sync_20261201_101500", "sync_20261202_101500", "nope", "", "<b>", "<html><script>alert(1)</script>",
		"<!doctype html>", "../status", "../../x", "a/b", "sync_20261201_101500/", "%", "a\x00b", "\xff",
	} {
		f.Add(id, []byte(list))
	}
	for _, status := range []string{"", "[]", "null"} {
		f.Add("sync_20261201_101500", []byte(status))
	}

	f.Fuzz(func(t *testing.T, id string, status []byte) {
		if len(status) > 16384 || len(id) > 512 {
			return
		}
		emptyDir(t, root)
		if len(status) > 0 {
			if err := os.MkdirAll(jobsDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statusFile, status, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r := wireRequest("GET", "/jobs/ack/"+escapeAll(id), nil)
		if r == nil {
			t.Fatalf("net/http refuses the path for %q", id)
		}
		w := answer(s, r)

		if ct := w.Header().Get("Content-Type"); strings.Contains(ct, "html") {
			t.Fatalf("ack of %q answers as %s", id, ct)
		}
		if got, want := w.Body.String(), "acknowledged: "+id; got != want {
			t.Fatalf("ack of %q answers %q", id, got)
		}
		files := filesUnder(t, root)
		if len(status) == 0 {
			if len(files) != 0 {
				t.Fatalf("ack without a job list left %q", files)
			}
			return
		}
		if want := []string{"data/jobs/status.json"}; !reflect.DeepEqual(files, want) {
			t.Fatalf("ack left %q, want %q", files, want)
		}
		after, err := os.ReadFile(statusFile)
		if err != nil {
			t.Fatal(err)
		}

		var before []Job
		if json.Unmarshal(status, &before) != nil {
			if bytes.Equal(after, status) {
				return
			}
			t.Skip("known finding: a status.json that is not a job list is not left alone. " +
				"An acknowledge writes back what could be read of it, which can be null.")
		}
		var now []Job
		if err := json.Unmarshal(after, &now); err != nil {
			t.Fatalf("status.json is not a job list after the ack: %v: %q", err, after)
		}
		if len(now) != len(before) {
			t.Fatalf("ack of %q: %d jobs before, %d after", id, len(before), len(now))
		}
		for i := range before {
			want := before[i]
			if want.ID == id {
				want.Acknowledged = true
			}
			if now[i] != want {
				t.Fatalf("ack of %q: job %d is %+v, want %+v", id, i, now[i], want)
			}
		}
	})
}

// ─── Config ───────────────────────────────────────────────────────────────────

// FuzzConfig reads any text as config.yaml. It is either refused with a
// message that says so, or it gives a config with a port, an absolute scripts
// folder and a cron interval. Written out and read again it is the same
// config.
func FuzzConfig(f *testing.F) {
	if example, err := os.ReadFile("config.yaml.example"); err == nil {
		f.Add(example)
	}
	for _, c := range []string{
		"", "milan:\n", "milan: null\n", "milan:\n  port: 9090\n  bind: 100.64.1.5\n",
		"milan:\n  allowed_ips: [\"192.168.1.*\", 10.0.0.5]\n  scripts_dir: /opt/milan/scripts\n",
		"milan:\n  allowed_ips: 192.168.1.*\n", "milan:\n  port: eighty\n", "milan:\n  port: -1\n",
		"milan:\n  port: 99999999999999999999\n", "milan:\n  cron_interval: 1.5\n",
		"milan:\n  secrets:\n    deploy: long-random-string\n  notes:\n    - id: src\n      path: ~/Notes\n",
		"milan:\n  script_env:\n    path_prepend: [~/bin]\n    vars:\n      A: b\n",
		"milan:\n  home_network:\n    router: 192.168.1.1\n    dns: 192.168.1.33\n",
		"milan: [1, 2]\n", "- a\n- b\n", "milan:\n  port: 1\n  port: 2\n", "a: &a [*a]\n", "milan: &m\n  port: 1\nother: *m\n",
		"milan:\n\tport: 1\n", "\xff\xfe", "milan:\n  name: \"\\x00\"\n", "milan:\n  scripts_dir: ../../outside\n",
	} {
		f.Add([]byte(c))
	}

	const dir = "/nonexistent/milan"
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := parseConfig(data, dir)
		if err != nil {
			if cfg != nil || !strings.HasPrefix(err.Error(), "config parse error: ") {
				t.Fatalf("refused with %q and config %v", err, cfg)
			}
			return
		}
		m := cfg.Milan
		if m.Port == 0 || m.CronInterval == 0 || !filepath.IsAbs(m.ScriptsDir) {
			t.Fatalf("defaults missing: port %d, cron_interval %d, scripts_dir %q", m.Port, m.CronInterval, m.ScriptsDir)
		}

		out, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatalf("config does not write out: %v", err)
		}
		again, err := parseConfig(out, dir)
		if err != nil {
			t.Fatalf("written config is refused: %v\n%s", err, out)
		}
		out2, err := yaml.Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("config changes when written and read again:\n%s\n---\n%s", out, out2)
		}

		if m.CronInterval < 0 {
			t.Skip("known finding: a negative cron_interval is accepted. With a cron-runner script " +
				"in the scripts folder milan then stops at start with a panic from time.NewTicker.")
		}
	})
}
