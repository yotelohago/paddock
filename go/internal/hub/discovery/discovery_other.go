//go:build !darwin && !linux

package discovery

import (
	"context"
	"errors"
)

func announce(ctx context.Context, s Service) error {
	return errors.New("mDNS announcement not supported on this OS")
}
