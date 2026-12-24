//go:build !darwin

package bitwarden

import "net"

// reviveDesktop is a no-op: starting the Bitwarden app is implemented on macOS only.
func reviveDesktop([]string, error) bool { return false }

func peerPID(net.Conn) int { return 0 }
