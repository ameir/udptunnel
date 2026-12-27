// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import (
	"io"
	"net"

	"golang.org/x/net/ipv4"
)

const (
	// maxUDPSendBatch / maxUDPRecvBatch bound one sendmmsg/recvmmsg call. With
	// GSO a single send entry can carry up to maxGSOSegments packets, so these
	// bound syscalls rather than packets.
	maxUDPSendBatch = 128
	maxUDPRecvBatch = 64

	// maxDatagramSize is the largest UDP payload that can arrive. A GSO
	// super-packet is bounded by the 64 KiB UDP ceiling.
	maxDatagramSize = 1 << 16

	// oobSpaceSize leaves room for the UDP_GRO control message carrying a
	// coalesced datagram's segment size.
	oobSpaceSize = 64
)

// udpPacket is one tunneled IP packet and the peer it should be sent to.
//
// When gso is non-zero the packet is already a complete UDP_SEGMENT
// super-packet in the tunnel's wire form: data holds consecutive IP packets
// of gso bytes each (the last possibly shorter), so it goes out as one message
// with that segment size and is never copied or re-coalesced.
type udpPacket struct {
	data []byte
	addr *net.UDPAddr
	gso  int
}

// udpBatchSender writes tunneled packets with sendmmsg, coalescing runs of
// equally sized packets for the same peer into UDP_SEGMENT super-packets.
type udpBatchSender struct {
	conn *ipv4.PacketConn

	// msgs, bufs, and counts are reused across calls so a steady stream does not
	// allocate. counts[i] is how many packets msgs[i] carries, which lets a
	// partially accepted batch be retried exactly.
	msgs   []ipv4.Message
	bufs   [][1][]byte
	counts []int

	gso        *gsoCoalescer
	gsoEnabled bool

	// logf, when non-nil, reports state changes such as the one-time GSO
	// fallback to unbatched sends. It is set by the tunnel; tests may leave
	// it nil.
	logf func(format string, args ...interface{})
}

func newUDPBatchSender(conn *net.UDPConn, gso bool) *udpBatchSender {
	s := &udpBatchSender{
		conn:       ipv4.NewPacketConn(conn),
		msgs:       make([]ipv4.Message, 0, maxUDPSendBatch),
		bufs:       make([][1][]byte, maxUDPSendBatch),
		counts:     make([]int, 0, maxUDPSendBatch),
		gsoEnabled: gso,
	}
	if gso {
		s.gso = newGSOCoalescer()
	}
	return s
}

func (s *udpBatchSender) ensureBufs(n int) {
	if cap(s.bufs) < n {
		s.bufs = make([][1][]byte, n, max(n, cap(s.bufs)*2))
	} else if len(s.bufs) < n {
		s.bufs = s.bufs[:n]
	}
}

func (s *udpBatchSender) appendMsg(data []byte, addr *net.UDPAddr, oob []byte) {
	idx := len(s.msgs)
	s.ensureBufs(idx + 1)
	s.bufs[idx][0] = data
	s.msgs = append(s.msgs, ipv4.Message{
		Buffers: s.bufs[idx][:],
		Addr:    addr,
		OOB:     oob,
	})
}

// WriteBatch sends packets and returns how many the kernel accepted, so the
// caller can retry the remainder.
func (s *udpBatchSender) WriteBatch(packets []udpPacket) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}

	msgs, counts := s.coalesce(packets)

	sentMsgs, sentPkts := 0, 0
	for sentMsgs < len(msgs) {
		end := sentMsgs + maxUDPSendBatch
		if end > len(msgs) {
			end = len(msgs)
		}

		n, err := s.conn.WriteBatch(msgs[sentMsgs:end], 0)
		// x/net returns the raw syscall result alongside the error, which on
		// failure is -1. Normalise it before it reaches any arithmetic or
		// slicing: sentMsgs += -1 would rewind this loop and writeUnbatched
		// would then slice packets at a negative index.
		if n < 0 {
			n = 0
		}
		for i := 0; i < n && sentMsgs+i < len(counts); i++ {
			sentPkts += counts[sentMsgs+i]
		}
		sentMsgs += n

		if err != nil {
			// Only disable GSO when the kernel actually rejected segmentation:
			// either the socket option is unsupported globally, or the failing
			// message itself carried a UDP_SEGMENT control message. A single
			// EMSGSIZE/EINVAL on an ordinary unsegmented datagram must not
			// permanently turn off GSO for the whole process.
			if s.gsoEnabled && s.shouldDisableGSO(msgs, sentMsgs, err) {
				s.disableGSO(err)
				return s.writeUnbatched(packets, sentPkts)
			}
			return sentPkts, err
		}
		if n == 0 {
			return sentPkts, io.ErrNoProgress
		}
	}
	return sentPkts, nil
}

// disableGSO turns segmentation off for this sender for good and reports the
// reason, so a silent fallback to the slower unbatched path is visible in the
// daemon log. It is called at most once per sender (gsoEnabled is cleared).
func (s *udpBatchSender) disableGSO(err error) {
	if !s.gsoEnabled {
		return
	}
	s.gsoEnabled = false
	if s.logf != nil {
		s.logf("UDP_SEGMENT rejected, disabling GSO for this socket: %v", err)
	}
}

// shouldDisableGSO reports whether err on msgs[failIdx] indicates that UDP
// segmentation offload itself is unsupported or rejected, rather than a
// per-packet error on an ordinary unsegmented datagram.
func (s *udpBatchSender) shouldDisableGSO(msgs []ipv4.Message, failIdx int, err error) bool {
	if !isGSORejection(err) {
		return false
	}
	if gsoUnsupportedErr(err) {
		return true
	}
	return failIdx >= 0 && failIdx < len(msgs) && udpSegmentSize(msgs[failIdx].OOB) > 0
}

// writeUnbatched sends packets[start:] with one datagram per message, which is
// what the kernel is left with when it rejects segmentation. A super-packet is
// split back into its segments here, one datagram each.
func (s *udpBatchSender) writeUnbatched(packets []udpPacket, start int) (int, error) {
	sendOne := func(data []byte, addr *net.UDPAddr) error {
		s.msgs = s.msgs[:0]
		s.appendMsg(data, addr, nil)
		n, err := s.conn.WriteBatch(s.msgs, 0)
		if n < 0 {
			n = 0
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		return nil
	}
	sent := start
	for sent < len(packets) {
		p := packets[sent]
		if p.gso <= 0 {
			if err := sendOne(p.data, p.addr); err != nil {
				return sent, err
			}
			sent++
			continue
		}
		for off := 0; off < len(p.data); off += p.gso {
			end := off + p.gso
			if end > len(p.data) {
				end = len(p.data)
			}
			if err := sendOne(p.data[off:end], p.addr); err != nil {
				return sent, err
			}
		}
		sent++
	}
	return sent, nil
}

// coalesce groups packets into messages. Consecutive packets with the same size
// and destination become one UDP_SEGMENT message; everything else is sent
// individually.
func (s *udpBatchSender) coalesce(packets []udpPacket) ([]ipv4.Message, []int) {
	s.msgs = s.msgs[:0]
	s.counts = s.counts[:0]
	s.ensureBufs(len(packets))

	if !s.gsoEnabled {
		for _, p := range packets {
			if p.gso > 0 {
				// A super-packet may not go out segmented once the kernel has
				// rejected segmentation, so its segment size is honoured by
				// sending each segment as its own datagram. Only the last
				// segment completes the input packet, so the counts stay aligned
				// with the caller's packet slice: a partial send then retries
				// from the right packet instead of dropping the rest.
				for off := 0; off < len(p.data); off += p.gso {
					end := off + p.gso
					if end > len(p.data) {
						end = len(p.data)
					}
					s.appendMsg(p.data[off:end], p.addr, nil)
					if end == len(p.data) {
						s.counts = append(s.counts, 1)
					} else {
						s.counts = append(s.counts, 0)
					}
				}
				continue
			}
			s.appendMsg(p.data, p.addr, nil)
			s.counts = append(s.counts, 1)
		}
		return s.msgs, s.counts
	}

	s.gso.reset()

	for i := 0; i < len(packets); {
		first := packets[i]

		// A super-packet the TUN side already built goes out as it is: the
		// data is already the wire form and the segment size is already known,
		// so no copy or run detection is needed.
		if first.gso > 0 {
			s.appendMsg(first.data, first.addr, s.gso.appendControl(first.gso))
			s.counts = append(s.counts, 1)
			i++
			continue
		}

		seg := len(first.data)

		if seg == 0 || seg > maxGSOBatchBytes {
			s.appendMsg(first.data, first.addr, nil)
			s.counts = append(s.counts, 1)
			i++
			continue
		}

		// Extend the run while packets match in size and destination and the
		// super-packet still fits in one UDP datagram.
		j := i + 1
		for j < len(packets) && j-i < maxGSOSegments {
			p := packets[j]
			if p.gso > 0 || len(p.data) != seg || !udpAddrEqual(p.addr, first.addr) {
				break
			}
			if (j-i+1)*seg > maxGSOBatchBytes {
				break
			}
			j++
		}

		if j-i < 2 {
			s.appendMsg(first.data, first.addr, nil)
			s.counts = append(s.counts, 1)
			i++
			continue
		}

		data, control := s.gso.pack(packets[i:j], seg)
		s.appendMsg(data, first.addr, control)
		s.counts = append(s.counts, j-i)
		i = j
	}
	return s.msgs, s.counts
}

// udpBatchReceiver drains datagrams with recvmmsg, optionally with UDP_GRO so a
// peer's GSO super-packet arrives as one buffer.
//
// Every buffer reserves headroom bytes at the front. That space is where the
// TUN device writes the virtio_net_hdr for the packet that follows, so the
// received bytes can be handed to the device without moving them.
type udpBatchReceiver struct {
	conn     *ipv4.PacketConn
	headroom int
	msgs     []ipv4.Message
	// raw holds the full buffers (headroom included); msgs[i].Buffers points
	// at raw[i][headroom:] so recvmmsg writes the payload at the right offset.
	// The headroom is where a written packet's virtio header goes, so a
	// received datagram can be handed to the TUN device without being moved.
	raw [][]byte
}

func newUDPBatchReceiver(conn *net.UDPConn, gro bool, headroom int) *udpBatchReceiver {
	r := &udpBatchReceiver{
		conn:     ipv4.NewPacketConn(conn),
		headroom: headroom,
		msgs:     make([]ipv4.Message, maxUDPRecvBatch),
		raw:      make([][]byte, maxUDPRecvBatch),
	}
	for i := range r.raw {
		r.raw[i] = make([]byte, headroom+maxDatagramSize)
		r.msgs[i].Buffers = [][]byte{r.raw[i][headroom:]}
		if gro {
			r.msgs[i].OOB = make([]byte, oobSpaceSize)
		}
	}
	return r
}

// readBatch drains up to maxUDPRecvBatch datagrams in one recvmmsg call. The
// returned messages alias the receiver's internal buffers and are only valid
// until the next call.
//
// flags=0 returns as soon as the socket is empty rather than waiting for a full
// batch, so it adds no latency.
func (r *udpBatchReceiver) readBatch() ([]ipv4.Message, error) {
	n, err := r.conn.ReadBatch(r.msgs, 0)
	// x/net returns the raw syscall result alongside the error, which on
	// failure is -1 rather than 0. Slicing by that panics with
	// "slice bounds out of range [:-1]". Clamp before slicing: the panic was
	// reachable whenever recvmmsg failed for a reason other than EAGAIN,
	// including the EINTR that Ctrl-C causes while it blocks in the syscall.
	if n < 0 {
		n = 0
	}
	return r.msgs[:n], err
}
