//go:build linux

package tun

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Open creates a TUN device, named name or kernel-assigned when empty, with
// MTU mtu, and turns on the checksum and segmentation offloads the datapath
// relies on.
func Open(name string, mtu int) (*Device, error) {
	const cloneDev = "/dev/net/tun"
	fd, err := unix.Open(cloneDev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", cloneDev, err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	devName := ifr.Name()

	// The offloads are what make the kernel hand us a GSO super-packet on read
	// and accept one on write. Checksum offload is a prerequisite for the
	// segmentation ones.
	offloads := unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, offloads); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETOFFLOAD: %w", err)
	}
	// UDP segmentation offload (inner UDP over the tunnel) arrived in Linux
	// 6.2; a kernel without it still offloads TCP, and UDP super-packets then
	// fall back to one write per packet.
	uso := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, offloads|unix.TUN_F_USO4|unix.TUN_F_USO6) == nil

	// The header size defaults to the plain struct, but pin it so a kernel or
	// configuration that grew extra fields cannot shift every packet. Unlike
	// TUNSETOFFLOAD, this ioctl takes a pointer to the size.
	hdrSz := int32(HeaderLen)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETVNETHDRSZ,
		uintptr(unsafe.Pointer(&hdrSz))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETVNETHDRSZ: %w", errno)
	}

	if err := setMTU(devName, mtu); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("setting MTU %d on %s: %w", mtu, devName, err)
	}

	// The fd must be non-blocking before the Go runtime takes it over as an
	// os.File, so reads wait in the netpoller and Close unblocks them.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("setting non-blocking: %w", err)
	}
	file := os.NewFile(uintptr(fd), devName)
	if file == nil {
		unix.Close(fd)
		return nil, errors.New("creating the tun device file")
	}
	return &Device{
		file:    file,
		name:    devName,
		readBuf: make([]byte, HeaderLen+MaxPacket),
		uso:     uso,
	}, nil
}

// setMTU sets the MTU of the named interface.
func setMTU(name string, mtu int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	ifr.SetUint32(uint32(mtu))
	return unix.IoctlIfreq(fd, unix.SIOCSIFMTU, ifr)
}

func (d *Device) Name() string { return d.name }

func (d *Device) Close() error { return d.file.Close() }

// SupportsGSO reports whether WritePacket accepts a super-packet of the given
// virtio GSO type without returning ErrUnsupportedGSO. Callers that compact
// buffers in place can check this first to avoid mutating a buffer they would
// need intact for a per-packet fallback.
func (d *Device) SupportsGSO(gsoType uint8) bool {
	if d.plain {
		return false
	}
	return gsoType != GSOUDPv4 || d.uso
}
