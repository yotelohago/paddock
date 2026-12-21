//go:build updatetest

package protocol

// Lab builds only (-tags updatetest, never in releases): an updateAgent test
// against a local server sets the download prefix at build time with
//
//	-ldflags "-X github.com/yotelohago/paddock/go/internal/protocol.testUpdatePrefix=https://192.0.2.1:9443/download/"
var testUpdatePrefix string

func init() {
	if testUpdatePrefix != "" {
		updateDownloadPrefix = testUpdatePrefix
	}
}
