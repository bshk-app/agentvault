//go:build !windows

// Package config resolves AgentVault's default on-disk locations (vault + identity).
// SSOT for the zero-config store paths the daemon auto-discovers and `av setup` writes.
package config

import (
	"os"
	"path/filepath"
	"runtime"
)

// DefaultConfigDir is $XDG_CONFIG_HOME/agentvault, else ~/.config/agentvault.
func DefaultConfigDir() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "agentvault")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "agentvault")
}

func DefaultVaultPath() string             { return filepath.Join(DefaultConfigDir(), "vault.age") }
func DefaultEnclaveIdentityPath() string   { return filepath.Join(DefaultConfigDir(), "identity.enc") }
func DefaultPlaintextIdentityPath() string { return filepath.Join(DefaultConfigDir(), "identity.txt") }

// DefaultStateDir is where data that must outlive a cache cleaner and a reboot lives
// (the audit log): ~/Library/Logs/agentvault on macOS, else $XDG_STATE_HOME/agentvault
// or ~/.local/state/agentvault. The socket's own directory is a cache directory on
// macOS and a tmpfs ($XDG_RUNTIME_DIR) on Linux.
func DefaultStateDir() string {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Logs", "agentvault")
	}
	if x := os.Getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "agentvault")
	}
	return filepath.Join(home, ".local", "state", "agentvault")
}
