// Copyright 2017, The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE.md file.

package main

import "testing"

// TestGSOChunkLimitKeepsSegmentsWithinKernelLimit verifies the send chunk size
// respects both the kernel's 64 KiB UDP payload and its cap on segments per
// UDP_SEGMENT message, so a small-MTU tunnel cannot start tripping EINVAL.
func TestGSOChunkLimitKeepsSegmentsWithinKernelLimit(t *testing.T) {
	for _, segSize := range []int{64, 512, 576, 1000, 1420, 8960, 65479} {
		limit := gsoChunkLimit(segSize)
		if limit > maxGSOBatchBytes {
			t.Fatalf("segSize %d: limit %d exceeds the 64 KiB ceiling", segSize, limit)
		}
		if segs := limit / segSize; segs > maxUDPGSOSegments {
			t.Fatalf("segSize %d: limit allows %d segments, more than the kernel's %d", segSize, segs, maxUDPGSOSegments)
		}
		if limit < segSize {
			t.Fatalf("segSize %d: limit %d cannot hold one segment", segSize, limit)
		}
	}
}
