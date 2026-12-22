package config

import "os"

// UserHomeDir returns the current user's home directory.
// It uses os.UserHomeDir, which reads %USERPROFILE% on Windows and $HOME on
// Unix. It falls back to $HOME when the OS lookup fails.
func UserHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return os.Getenv("HOME")
}
