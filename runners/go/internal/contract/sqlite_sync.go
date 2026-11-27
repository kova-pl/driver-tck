package contract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var markerName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)

func signalPath(dir, signal string) (string, error) {
	if !filepath.IsAbs(dir) || !markerName.MatchString(signal) {
		return "", errors.New("invalid SQLite synchronization directory or marker name")
	}
	return filepath.Join(dir, "signal-"+signal), nil
}

func waitForSignal(ctx context.Context, dir, signal string) error {
	path, err := signalPath(dir, signal)
	if err != nil {
		return err
	}
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

func publishSignal(dir, signal string) error {
	path, err := signalPath(dir, signal)
	if err != nil {
		return err
	}
	// An empty file is the entire marker. Exclusive creation publishes it
	// atomically and catches accidental duplicate publishers.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return file.Close()
}
