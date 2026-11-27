package contract

import (
	"errors"
	"strconv"

	"golang.org/x/sys/unix"
)

func descriptorOpen(_ string, name string) (bool, error) {
	fd, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		return false, err
	}
	// Looking up /dev/fd/<n> can fail for a live descriptor on Darwin.
	// Check its status in the process descriptor table directly.
	for {
		_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EBADF):
			return false, nil
		default:
			return err == nil, err
		}
	}
}
