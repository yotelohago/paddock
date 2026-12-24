package agent

import (
	"regexp"
	"strings"
)

// Process lists are asked for unsigned (the hub, and anyone who can read
// it, sees them), so command lines go out with what looks like a secret
// replaced: the value of an option or environment assignment whose name
// ends in password, token, secret, a key… ("--password=x", "--token x",
// "DB_PASSWORD=x"), and the password in a URL ("https://alex:x@host").
// It's a best effort: a secret passed any other way ("-px") still shows.

const redacted = "[redacted]"

var (
	secretNames = []string{"password", "passwd", "passphrase", "secret", "token", "apikey", "api-key",
		"access-key", "secret-key", "private-key", "credential", "credentials"}
	urlPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*):[^\s/@]*@`)
)

func secretName(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimLeft(name, "-")), "_", "-")
	for _, s := range secretNames {
		if n == s || strings.HasSuffix(n, "-"+s) || strings.HasSuffix(n, "."+s) || strings.HasSuffix(n, s) && len(n) > len(s) && !strings.HasPrefix(name, "-") {
			return true
		}
	}
	return false
}

// redactCommand returns cmd with the secrets in its arguments replaced.
func redactCommand(cmd string) string {
	if cmd == "" {
		return cmd
	}
	words := strings.Split(cmd, " ")
	for i := 1; i < len(words); i++ {
		w := words[i]
		if name, _, ok := strings.Cut(w, "="); ok && name != "" && secretName(name) {
			words[i] = name + "=" + redacted
			continue
		}
		if strings.HasPrefix(w, "-") && !strings.Contains(w, "=") && secretName(w) && i+1 < len(words) && words[i+1] != "" && !strings.HasPrefix(words[i+1], "-") {
			words[i+1] = redacted
			i++
		}
	}
	return urlPassword.ReplaceAllString(strings.Join(words, " "), "${1}:"+redacted+"@")
}
