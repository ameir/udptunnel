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

	// maxGROSpare is the spare capacity reserved behind each packet handed to
	// the TUN device. The device's own GRO appends into that space when it
	// merges a flow, and it refuses to merge at all without it.
	maxGROSpare = 64 << 10
)

// udpPacket is one tunneled IP packet and the peer it should be sent to.
type udpPacket struct {
	data []byte
	addr *net.UDPAddr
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
		s.bufs = make([][1][]byte, n)
	} else if len(s.bufs) < n {
		s.bufs = s.bufs[:n]
	}
}

func (s *udpBatchSender) appendMsg(data []byte, addr *net.UDPAddr, oob []byte) {
	idx := len(s.msgs)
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
			// A kernel that cannot segment rejects the coalesced message with
			// EMSGSIZE/EINVAL. Disable GSO and resend the remainder one
			// datagram at a time rather than dropping traffic.
			if s.gsoEnabled && isGSORejection(err) {
				s.gsoEnabled = false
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

// writeUnbatched sends packets[start:] as one message each.
func (s *udpBatchSender) writeUnbatched(packets []udpPacket, start int) (int, error) {
	sent := start
	for sent < len(packets) {
		end := sent + maxUDPSendBatch
		if end > len(packets) {
			end = len(packets)
		}

		s.msgs = s.msgs[:0]
		s.ensureBufs(end - sent)
		for _, p := range packets[sent:end] {
			s.appendMsg(p.data, p.addr, nil)
		}

		n, err := s.conn.WriteBatch(s.msgs, 0)
		if n < 0 {
			n = 0
		}
		sent += n
		if err != nil {
			return sent, err
		}
		if n == 0 {
			return sent, io.ErrNoProgress
		}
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
			s.appendMsg(p.data, p.addr, nil)
			s.counts = append(s.counts, 1)
		}
		return s.msgs, s.counts
	}

	s.gso.reset()

	for i := 0; i < len(packets); {
		first := packets[i]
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
			if len(p.data) != seg || !udpAddrEqual(p.addr, first.addr) {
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
	raw [][]byte
	// arena backs packets split out of a GRO super-packet, which need their own
	// headroom because the segments are contiguous on the wire.
	arena []byte
	// split holds the resulting per-packet views, headroom included.
	split [][]byte
	// single holds the single-element view returned for uncoalesced datagrams
	// without allocating a [][]byte per packet.
	single [1][]byte
}

func newUDPBatchReceiver(conn *net.UDPConn, gro bool, headroom int) *udpBatchReceiver {
	r := &udpBatchReceiver{
		conn:     ipv4.NewPacketConn(conn),
		headroom: headroom,
		msgs:     make([]ipv4.Message, maxUDPRecvBatch),
		raw:      make([][]byte, maxUDPRecvBatch),
	}
	if gro {
		// A single datagram can hold at most 64 KiB, and splitting it yields at
		// most 64 KiB of packets plus per-packet headroom.
		r.arena = make([]byte, 0, maxDatagramSize+maxUDPRecvBatch*(headroom+maxGROSpare))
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

// packets returns write-ready buffers for msg i: one per IP packet, starting at
// the beginning of the backing buffer so the device can place the virtio header
// in the headroom and then write from offset r.headroom.
//
// A datagram that UDP_GRO did not coalesce is one packet and needs no copy. A
// coalesced datagram is a run of contiguous IP packets with no gaps, so each
// segment after the first would have its virtio header overwrite the tail of its
// predecessor; those are copied into the arena to give every packet its own
// headroom.
//
// The arena is only reset by resetArena, so the slices stay valid for the whole
// batch.
func (r *udpBatchReceiver) packets(msgs []ipv4.Message, i int) [][]byte {
	msg := &msgs[i]
	n := msg.N
	gso := gsoSizeFromOOB(msg.OOB[:msg.NN])
	if gso <= 0 || n <= gso {
		r.single[0] = r.raw[i][:r.headroom+n]
		return r.single[:]
	}

	payload := msg.Buffers[0][:n]

	// The TUN device's GRO re-merges the segments of one flow into the first
	// segment's buffer, appending into its spare capacity. Only the first
	// segment therefore needs room to grow; giving every segment spare would
	// copy 64 KiB per packet for no benefit.
	spare := 0
	if len(payload) > gso {
		spare = len(payload) - gso
	}

	r.split = r.split[:0]
	for off := 0; off < len(payload); off += gso {
		end := off + gso
		if end > len(payload) {
			end = len(payload)
		}
		segLen := end - off

		grow := 0
		if off == 0 {
			grow = spare
		}

		// Extend the arena without zeroing: the copy below overwrites every
		// byte that is used, so make()'s implicit memclr is pure waste here.
		start := len(r.arena)
		need := start + r.headroom + segLen + grow
		if need > cap(r.arena) {
			grown := make([]byte, need, need*2)
			copy(grown, r.arena)
			r.arena = grown
		} else {
			r.arena = r.arena[:need]
		}
		copy(r.arena[start+r.headroom:], payload[off:end])

		// The buffer starts at the headroom so the device can write the
		// virtio header into it and then transmit from offset headroom.
		// Capacity is capped at this segment's own spare so GRO can never
		// append across into the next segment.
		lo := start
		hi := start + r.headroom + segLen
		r.split = append(r.split, r.arena[lo:hi:hi+grow])
	}
	return r.split
}

// resetArena releases the previous batch's split buffers. Slices returned by
// packets become invalid.
func (r *udpBatchReceiver) resetArena() {
	r.arena = r.arena[:0]
	r.split = r.split[:0]
}
