//go:build !darwin

package contract

import (
	"errors"
	"os"
	"syscall"
)

func descriptorOpen(path, name string) (bool, error) {
	_, err := os.Lstat(path + "/" + name)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.EBADF) {
		return false, nil
	}
	return err == nil, err
}
