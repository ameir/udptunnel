//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// tunFdRecvTimeout bounds how long OpenSocket waits for the VpnService side to
// send the fd, so a stalled peer cannot block daemon startup forever.
const tunFdRecvTimeout = 10 * time.Second

// OpenSocket receives an already-open TUN file descriptor over a Unix socket.
// It is used on Android, where VpnService creates and configures the tunnel
// while the daemon runs as an unprivileged app process. The fd has no
// IFF_VNET_HDR, so the device operates in plain packet mode without GSO.
func OpenSocket(socketName string) (*Device, error) {
	if socketName == "" {
		return nil, errors.New("tun: empty socket name")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{
		Name: "@" + socketName,
		Net:  "unix",
	})
	if err != nil {
		// Filesystem-namespaced LocalSocket fallback.
		conn, err = net.DialUnix("unix", nil, &net.UnixAddr{
			Name: socketName,
			Net:  "unix",
		})
	}
	if err != nil {
		return nil, fmt.Errorf("connecting to tun fd socket %q: %w", socketName, err)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(tunFdRecvTimeout)); err != nil {
		return nil, fmt.Errorf("setting tun fd read deadline: %w", err)
	}
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, oobFlags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("receiving tun fd: %w", err)
	}
	if oobFlags&unix.MSG_CTRUNC != 0 {
		// Linux may still have installed fds that fit before truncation.
		if msgs, parseErr := unix.ParseSocketControlMessage(oob[:oobn]); parseErr == nil {
			for i := range msgs {
				if fds, err := unix.ParseUnixRights(&msgs[i]); err == nil {
					for _, extra := range fds {
						unix.Close(extra)
					}
				}
			}
		}
		return nil, errors.New("tun: control message truncated before the fd was received")
	}
	if oobn == 0 {
		return nil, errors.New("tun: no file descriptor received")
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parsing tun fd control message: %w", err)
	}
	fd := -1
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil || len(fds) == 0 {
			continue
		}
		if fd < 0 {
			fd = fds[0]
			// Close any extra fds the peer sent; only one is used.
			for _, extra := range fds[1:] {
				unix.Close(extra)
			}
			continue
		}
		// A later control message is not needed, so close its fds too.
		for _, extra := range fds {
			unix.Close(extra)
		}
	}
	if fd < 0 {
		return nil, errors.New("tun: control message carried no fd")
	}
	// ReadMsgUnix does not expose MSG_CMSG_CLOEXEC, so set it explicitly to
	// keep the fd from leaking into an exec'd child (e.g. the "ip" helper).
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("setting tun fd non-blocking: %w", err)
	}
	file := os.NewFile(uintptr(fd), "android-tun")
	if file == nil {
		unix.Close(fd)
		return nil, errors.New("creating the tun device file")
	}
	return &Device{
		file:    file,
		name:    "android-tun",
		readBuf: make([]byte, HeaderLen+MaxPacket),
		plain:   true,
	}, nil
}
