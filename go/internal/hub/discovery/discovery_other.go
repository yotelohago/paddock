//go:build !darwin && !linux && !windows

package discovery

import (
	"context"
	"errors"
)

func announce(ctx context.Context, s Service) error {
	return errors.New("mDNS announcement not supported on this OS")
}
