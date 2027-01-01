package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The MSI (packaging/windows/paddock.wxs) enrolls by running `paddock.exe
// agent enroll` from a custom action. WiX only runs on Windows, so this
// checks the authored .wxs: the token properties, how the action is run, and
// that the command line it builds is one this binary's enroll flags take,
// with ENROLL_TOKEN_FILE reaching --token-file and the token itself on no
// command line.

type wxsProperty struct {
	ID     string `xml:"Id,attr"`
	Secure string `xml:"Secure,attr"`
	Hidden string `xml:"Hidden,attr"`
}

type wxsSetProperty struct {
	ID        string `xml:"Id,attr"`
	Value     string `xml:"Value,attr"`
	Condition string `xml:"Condition,attr"`
	Sequence  string `xml:"Sequence,attr"`
}

type wxsCustomAction struct {
	ID          string `xml:"Id,attr"`
	DllEntry    string `xml:"DllEntry,attr"`
	Execute     string `xml:"Execute,attr"`
	Impersonate string `xml:"Impersonate,attr"`
	Return      string `xml:"Return,attr"`
	HideTarget  string `xml:"HideTarget,attr"`
}

type wxsCustom struct {
	Action    string `xml:"Action,attr"`
	Condition string `xml:"Condition,attr"`
}

type wxsPackage struct {
	Properties    []wxsProperty     `xml:"Property"`
	SetProperties []wxsSetProperty  `xml:"SetProperty"`
	CustomActions []wxsCustomAction `xml:"CustomAction"`
	Sequence      []wxsCustom       `xml:"InstallExecuteSequence>Custom"`
}

func readWXS(t *testing.T) wxsPackage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "windows", "paddock.wxs"))
	if err != nil {
		t.Fatal(err)
	}
	// <?define?>/<?ifndef?> processing instructions are WiX's preprocessor; XML skips them.
	var doc struct {
		Package wxsPackage `xml:"Package"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Package
}

// formatMSI expands [PROPERTY] references as Windows Installer formats a
// property value; a property that isn't set becomes "".
func formatMSI(s string, props map[string]string) string {
	return regexp.MustCompile(`\[([A-Za-z_][A-Za-z0-9_.]*)\]`).ReplaceAllStringFunc(s, func(m string) string {
		return props[m[1:len(m)-1]]
	})
}

// splitWindowsArgs splits a command line the way a Go program's os.Args is
// built on Windows (CommandLineToArgvW's rules: quotes group, 2n backslashes
// before a quote are n, 2n+1 are n and a literal quote).
func splitWindowsArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote, started := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n++
				i++
			}
			if i < len(s) && s[i] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
				} else {
					inQuote = !inQuote
				}
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i--
			}
			started = true
		case c == '"':
			inQuote = !inQuote
			started = true
		case (c == ' ' || c == '\t') && !inQuote:
			if started {
				args = append(args, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	if started {
		args = append(args, cur.String())
	}
	return args
}

func TestSplitWindowsArgs(t *testing.T) {
	got := splitWindowsArgs(`"C:\Program Files\Paddock\paddock.exe" agent --token "" --x "a b" c\d "e\"f" "g\\"`)
	want := []string{`C:\Program Files\Paddock\paddock.exe`, "agent", "--token", "", "--x", "a b", `c\d`, `e"f`, `g\`}
	if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestMSITokenProperties(t *testing.T) {
	p := readWXS(t)
	props := map[string]wxsProperty{}
	for _, pr := range p.Properties {
		props[pr.ID] = pr
	}
	// Secure: passed from the client to the elevated install. ENROLL_TOKEN
	// is Hidden (never in the MSI log); ENROLL_TOKEN_FILE is only a path.
	if pr, ok := props["ENROLL_TOKEN"]; !ok || pr.Secure != "yes" || pr.Hidden != "yes" {
		t.Fatalf("ENROLL_TOKEN must be Secure and Hidden: %+v", pr)
	}
	if pr, ok := props["ENROLL_TOKEN_FILE"]; !ok || pr.Secure != "yes" {
		t.Fatalf("ENROLL_TOKEN_FILE must be a Secure property: %+v", pr)
	}
	var ca *wxsCustomAction
	for i := range p.CustomActions {
		if p.CustomActions[i].ID == "EnrollAgent" {
			ca = &p.CustomActions[i]
		}
	}
	// Deferred as LocalSystem, a failed enroll fails (and rolls back) the
	// install, and the action's data (the command line) isn't logged.
	if ca == nil || ca.DllEntry != "WixQuietExec" || ca.Execute != "deferred" || ca.Impersonate != "no" || ca.Return != "check" || ca.HideTarget != "yes" {
		t.Fatalf("EnrollAgent custom action: %+v", ca)
	}
	enrolls := func(cond string) bool {
		return strings.Contains(cond, "HUB_URL") && strings.Contains(cond, "ENROLL_TOKEN_FILE") &&
			strings.Contains(strings.ReplaceAll(cond, "ENROLL_TOKEN_FILE", ""), "ENROLL_TOKEN")
	}
	var scheduled bool
	for _, c := range p.Sequence {
		if c.Action == "EnrollAgent" {
			scheduled = enrolls(c.Condition)
		}
	}
	if !scheduled {
		t.Fatal("EnrollAgent must run when HUB_URL and ENROLL_TOKEN or ENROLL_TOKEN_FILE are given")
	}
}

// The command line EnrollAgent runs, for the given properties, as this
// binary's enroll flags read it.
func msiEnrollArgs(t *testing.T, props map[string]string) enrollArgs {
	t.Helper()
	var set *wxsSetProperty
	sets := readWXS(t).SetProperties
	for i := range sets {
		if sets[i].ID == "EnrollAgent" {
			set = &sets[i]
		}
	}
	if set == nil || set.Sequence != "execute" || !strings.Contains(set.Condition, "ENROLL_TOKEN_FILE") {
		t.Fatalf("SetProperty EnrollAgent: %+v", set)
	}
	props["INSTALLFOLDER"] = `C:\Program Files\Paddock\`
	argv := splitWindowsArgs(formatMSI(set.Value, props))
	if len(argv) < 3 || argv[0] != `C:\Program Files\Paddock\paddock.exe` || argv[1] != "agent" || argv[2] != "enroll" {
		t.Fatalf("EnrollAgent runs %q", argv)
	}
	var e enrollArgs
	if _, err := agentFlags("enroll", argv[3:], e.flags); err != nil {
		t.Fatalf("paddock agent enroll refuses the MSI's arguments %q: %v", argv[3:], err)
	}
	return e
}

func TestMSIEnrollCommandLine(t *testing.T) {
	t.Setenv(enrollTokenEnv, "")
	os.Unsetenv(enrollTokenEnv)
	base := func() map[string]string {
		return map[string]string{"HUB_URL": "https://hub.example.com:8080", "HUB_FINGERPRINT": "0ffdb443", "ADMIN_KEYS": "42e85a6e,aa11"}
	}

	// ENROLL_TOKEN_FILE: the path reaches --token-file, the token no command line.
	dir := t.TempDir()
	file := filepath.Join(dir, "paddock token.txt") // a space, as under C:\Program Files
	if err := os.WriteFile(file, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	props := base()
	props["ENROLL_TOKEN_FILE"] = file
	e := msiEnrollArgs(t, props)
	if e.tokenFile != file || e.token != "" || e.hub != "https://hub.example.com:8080" || e.hubFP != "0ffdb443" || e.keys != "42e85a6e,aa11" || e.hubCA != "" {
		t.Fatalf("%+v", e)
	}
	if runtime.GOOS != "windows" { // Windows checks the file's ACL (TestTokenFileACLWindows)
		if tok, err := enrollToken(e.token, e.tokenFile); err != nil || tok != testToken {
			t.Fatalf("token from the file: %q, %v", tok, err)
		}
	}

	// ENROLL_TOKEN (older callers) still works: an empty --token-file is not given.
	props = base()
	props["ENROLL_TOKEN"] = testToken
	e = msiEnrollArgs(t, props)
	if e.token != testToken || e.tokenFile != "" {
		t.Fatalf("%+v", e)
	}
	if tok, err := enrollToken(e.token, e.tokenFile); err != nil || tok != testToken {
		t.Fatalf("token from ENROLL_TOKEN: %q, %v", tok, err)
	}

	// Both: refused before the file is read, so the install fails instead of picking one.
	props["ENROLL_TOKEN_FILE"] = file
	e = msiEnrollArgs(t, props)
	if _, err := enrollToken(e.token, e.tokenFile); err == nil || !strings.Contains(err.Error(), "give the enrollment token once") {
		t.Fatalf("both token properties: %v", err)
	}
}
