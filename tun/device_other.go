//go:build !linux

package tun

import "errors"

// Open is not implemented off Linux: this package only supports the Linux TUN
// device with virtio-net offloads.
func Open(name string, mtu int) (*Device, error) {
	return nil, errors.New("tun: TUN devices are only supported on Linux")
}

// OpenSocket is not implemented off Linux.
func OpenSocket(socketName string) (*Device, error) {
	return nil, errors.New("tun: TUN devices are only supported on Linux")
}

// Name returns the configured device name; a real one only exists on Linux.
func (d *Device) Name() string { return d.name }

// Close is a no-op off Linux.
func (d *Device) Close() error { return nil }

// SupportsGSO reports false: there is no device to ask off Linux.
func (d *Device) SupportsGSO(gsoType uint8) bool { return false }
