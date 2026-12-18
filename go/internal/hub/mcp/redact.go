package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Redaction (SPEC §20): a token can hide hostnames, IP addresses and
// usernames from the LLM. Every tool result passes through the redactor:
// known values from the hub's own data (machines, inventories, admin
// devices) become stable pseudonyms (host-1a2b3c, ip-…, user-…), keyed with
// the token's random salt, so the same machine keeps its pseudonym for that
// token and different tokens can't be correlated. IP addresses are also
// caught by pattern in free text (command output, notes), and usernames in
// home-folder paths. Pseudonyms in arguments are mapped back, so the LLM can
// say "get_machine host-1a2b3c".

type redactor struct {
	key               []byte
	hosts, ips, users bool
	exact             map[string]string // lower(value) → pseudonym
	reverse           map[string]string // pseudonym → value
	text              *regexp.Regexp    // known values (4+ characters) inside free text
}

var (
	ipv4Re      = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\b`)
	ipv6Re      = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[0-9A-Za-z._-]+)?`)
	homeRe      = regexp.MustCompile(`(?i)(/Users/|/home/|[A-Z]:\\Users\\)([^/\\\s"':]+)`)
	pseudonymRe = regexp.MustCompile(`\b(?:host|ip|user)-[0-9a-f]{6}\b`)
)

// Accounts every system has: not personal, and too common to hide.
var commonUsers = map[string]bool{"root": true, "admin": true, "administrator": true, "daemon": true, "nobody": true, "guest": true,
	"shared": true, "public": true, "default": true, "all users": true, "system": true, "ubuntu": true, "ec2-user": true, "debian": true}

// Fields that hold ids, never names: left alone.
var idKeys = map[string]bool{"id": true, "machineId": true, "machineIds": true, "commandId": true, "batchId": true, "proposalId": true,
	"tokenId": true, "keyId": true, "hardwareUUID": true, "targets": true}

func (s *Server) newRedactor(ctx context.Context, c caller) (*redactor, error) {
	if len(c.redact) == 0 {
		return nil, nil
	}
	r := &redactor{key: c.salt, exact: map[string]string{}, reverse: map[string]string{},
		hosts: slices.Contains(c.redact, protocol.RedactHostnames),
		ips:   slices.Contains(c.redact, protocol.RedactIPs),
		users: slices.Contains(c.redact, protocol.RedactUsernames)}
	ms, err := s.machines(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if r.hosts {
			r.addHost(m.Hostname)
			r.addHost(m.DisplayName)
			if m.ScreenSharingHost != nil {
				r.addHost(*m.ScreenSharingHost)
			}
		}
		if r.users && m.ConsoleUser != nil {
			r.add("user", *m.ConsoleUser)
		}
		inv, err := s.Views.Inventory(ctx, m.ID)
		if err != nil || inv == nil {
			continue
		}
		if r.hosts {
			r.addHost(inv.Hostname)
			r.addHost(inv.ComputerName)
			r.addHost(inv.LocalHostName)
		}
		if r.ips {
			for _, i := range inv.Interfaces {
				for _, a := range append(slices.Clone(i.IPv4), i.IPv6...) {
					r.addIP(a)
				}
			}
		}
		if r.users {
			if inv.AutoLoginUser != nil {
				r.add("user", *inv.AutoLoginUser)
			}
			for _, u := range inv.LocalUsers {
				r.add("user", u.Name)
				r.add("user", u.FullName)
			}
		}
	}
	if r.users {
		if keys, err := s.Store.ListAdminKeys(ctx); err == nil {
			for _, k := range keys {
				r.add("user", k.DeviceName)
			}
		}
	}
	// Free-text matching: longest first, so "web-1.example.com" wins over "web-1".
	var long []string
	for v := range r.exact {
		if len(v) >= 4 {
			long = append(long, regexp.QuoteMeta(v))
		}
	}
	sort.Slice(long, func(i, j int) bool {
		return len(long[i]) > len(long[j]) || (len(long[i]) == len(long[j]) && long[i] < long[j])
	})
	if len(long) > 0 {
		r.text = regexp.MustCompile(`(?i)(?:` + strings.Join(long, "|") + `)`)
	}
	return r, nil
}

func (r *redactor) pseudonym(kind, v string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(kind + "\x00" + strings.ToLower(v)))
	return kind + "-" + hex.EncodeToString(m.Sum(nil)[:3])
}

func (r *redactor) add(kind, v string) {
	v = strings.TrimSpace(v)
	if v == "" || commonUsers[strings.ToLower(v)] && kind == "user" {
		return
	}
	k := strings.ToLower(v)
	if _, ok := r.exact[k]; ok {
		return
	}
	p := r.pseudonym(kind, v)
	r.exact[k] = p
	r.reverse[p] = v
}

// addHost adds a name and, for a dotted name, its first label ("web-1" of
// "web-1.corp.example"), unless that's too generic to be telling.
func (r *redactor) addHost(v string) {
	v = strings.TrimSuffix(strings.TrimSpace(v), ".")
	if v == "" || strings.EqualFold(v, "localhost") {
		return
	}
	if _, err := netip.ParseAddr(v); err == nil {
		if r.ips {
			r.addIP(v)
		}
		return
	}
	r.add("host", v)
	if i := strings.IndexByte(v, '.'); i >= 3 {
		r.add("host", v[:i])
	}
}

func (r *redactor) addIP(v string) {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || a.IsLoopback() || a.IsUnspecified() {
		return
	}
	r.add("ip", a.String())
}

// apply redacts a tool result (any JSON-encodable value).
func (r *redactor) apply(v any) any {
	if r == nil {
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var generic any
	if json.Unmarshal(b, &generic) != nil {
		return v
	}
	return r.walk(generic, "")
}

func (r *redactor) walk(v any, key string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = r.walk(e, k)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = r.walk(e, key)
		}
		return x
	case string:
		if idKeys[key] {
			return x
		}
		return r.redactText(x, strings.Contains(strings.ToLower(key), "version") || strings.Contains(strings.ToLower(key), "build"))
	}
	return v
}

// redactText hides known values, IP addresses and home-folder names in s.
// versionLike: a version or build field, where 1.2.3.4 is not an address.
func (r *redactor) redactText(s string, versionLike bool) string {
	if s == "" {
		return s
	}
	if p, ok := r.exact[strings.ToLower(strings.TrimSpace(s))]; ok {
		return p
	}
	if r.users {
		s = homeRe.ReplaceAllStringFunc(s, func(m string) string {
			g := homeRe.FindStringSubmatch(m)
			if commonUsers[strings.ToLower(g[2])] || pseudonymRe.MatchString(g[2]) {
				return m
			}
			p, ok := r.exact[strings.ToLower(g[2])]
			if !ok {
				p = r.pseudonym("user", g[2])
			}
			return g[1] + p
		})
	}
	if r.text != nil {
		s = replaceBounded(s, r.text, func(m string) string { return r.exact[strings.ToLower(m)] })
	}
	if r.ips && !versionLike {
		s = replaceBounded(s, ipv4Re, func(m string) string {
			a, err := netip.ParseAddr(m)
			if err != nil || a.IsLoopback() || a.IsUnspecified() {
				return ""
			}
			return r.pseudonym("ip", a.String())
		})
		s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
			if strings.Count(m, ":") < 2 {
				return m
			}
			a, err := netip.ParseAddr(m)
			if err != nil || a.IsLoopback() || a.IsUnspecified() {
				return m
			}
			return r.pseudonym("ip", a.WithZone("").String())
		})
	}
	return s
}

// replaceBounded replaces matches that aren't part of a longer word or
// number ("10.0.0.5" in "10.0.0.50", "web-1" in "web-10"); with "" from f
// the match stays.
func replaceBounded(s string, re *regexp.Regexp, f func(string) string) string {
	idx := re.FindAllStringIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		if (m[0] > 0 && wordByte(s[m[0]-1])) || (m[1] < len(s) && (wordByte(s[m[1]]) || (s[m[1]] == '.' && m[1]+1 < len(s) && isDigit(s[m[1]+1])))) {
			continue
		}
		rep := f(s[m[0]:m[1]])
		if rep == "" {
			continue
		}
		b.WriteString(s[last:m[0]])
		b.WriteString(rep)
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

func wordByte(c byte) bool { return c == '_' || isDigit(c) || (c|0x20 >= 'a' && c|0x20 <= 'z') }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }

// unmask maps pseudonyms in a tool's arguments back to the real values, so
// lookups and proposals work; the audit keeps what the LLM sent.
func (r *redactor) unmask(args json.RawMessage) json.RawMessage {
	if r == nil || len(r.reverse) == 0 {
		return args
	}
	var v any
	if json.Unmarshal(args, &v) != nil {
		return args
	}
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				x[k] = walk(e)
			}
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
		case string:
			return pseudonymRe.ReplaceAllStringFunc(x, func(p string) string {
				if real, ok := r.reverse[p]; ok {
					return real
				}
				return p
			})
		}
		return v
	}
	b, err := json.Marshal(walk(v))
	if err != nil {
		return args
	}
	return b
}

func (r *redactor) note() string {
	var hidden []string
	if r.hosts {
		hidden = append(hidden, "hostnames (host-…)")
	}
	if r.ips {
		hidden = append(hidden, "IP addresses (ip-…)")
	}
	if r.users {
		hidden = append(hidden, "usernames (user-…)")
	}
	return "This token hides " + strings.Join(hidden, ", ") + " behind stable pseudonyms; use them, or machine ids, in arguments."
}
