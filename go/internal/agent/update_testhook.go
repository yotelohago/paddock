//go:build updatetest && !readonly

package agent

import (
	"crypto/x509"
	"encoding/base64"
)

// Lab builds only (-tags updatetest, never in releases): trust a test
// server's CA for updateAgent downloads, set at build time with
//
//	-ldflags "-X github.com/yotelohago/paddock/go/internal/agent.testUpdateCA=<base64 of the CA PEM>"
//
// (the download prefix is set the same way in the protocol package).
var testUpdateCA string

func init() {
	if testUpdateCA == "" {
		return
	}
	pem, err := base64.StdEncoding.DecodeString(testUpdateCA)
	if err != nil {
		panic("testUpdateCA: " + err.Error())
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		panic("testUpdateCA: no certificate")
	}
	updateRoots = pool
}
