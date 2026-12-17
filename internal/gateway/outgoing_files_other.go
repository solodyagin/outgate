//go:build !linux && !windows

package gateway

import "os"

func lockOutgoingFile(*os.File) error          { return ErrOutgoingPublication }
func replaceOutgoingFile(string, string) error { return ErrOutgoingPublication }
