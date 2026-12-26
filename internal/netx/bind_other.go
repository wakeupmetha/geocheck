//go:build !linux && !darwin

package netx

import "syscall"

// BindToDevice is a no-op on platforms without a per-socket interface binding
// option; the dialer's source-address pin still applies.
func BindToDevice(string) func(network, address string, c syscall.RawConn) error {
	return nil
}
