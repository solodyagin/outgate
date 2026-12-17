package gateway

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func lockOutgoingFile(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func replaceOutgoingFile(source, target string) error {
	directory, err := os.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	if err = os.Rename(source, target); err != nil {
		return errors.Join(err, directory.Close())
	}
	return errors.Join(directory.Sync(), directory.Close())
}
