package main

import (
	"testing"
	"time"
)

// fireAck waits for the ack timer to fire.
func fireAck(t *testing.T, w *ackWatch) {
	t.Helper()
	select {
	case <-w.C():
	case <-time.After(time.Second):
		t.Fatal("ack timer did not fire")
	}
}

func TestAckWatchReplyBeforeDeadlinePreventsMiss(t *testing.T) {
	const timeout = 20 * time.Millisecond
	w := newAckWatch(timeout, time.Minute)
	defer w.stop()

	w.sent()
	w.replied()
	if w.missed(time.Now()) {
		t.Fatal("a reply before the deadline was reported as a miss")
	}
}

func TestAckWatchNoReplyLogsOnceAndThrottlesRepeats(t *testing.T) {
	const throttle = 30 * time.Second
	const timeout = 20 * time.Millisecond
	w := newAckWatch(timeout, throttle)
	defer w.stop()

	now := time.Now()

	w.sent()
	fireAck(t, w)
	if !w.missed(now) {
		t.Fatal("first miss was suppressed")
	}
	// A later miss inside the throttle interval is suppressed.
	w.sent()
	fireAck(t, w)
	if w.missed(now.Add(time.Millisecond)) {
		t.Fatal("repeat miss inside the throttle was logged")
	}
	// After the throttle interval, the ongoing outage is reported again.
	w.sent()
	fireAck(t, w)
	if !w.missed(now.Add(throttle + time.Second)) {
		t.Fatal("miss after the throttle interval was suppressed")
	}
}

func TestAckWatchLateReplyAfterMissClearsState(t *testing.T) {
	w := newAckWatch(20*time.Millisecond, time.Minute)
	defer w.stop()

	now := time.Now()
	w.sent()
	fireAck(t, w)
	if !w.missed(now) {
		t.Fatal("miss was suppressed")
	}
	w.replied()
	if w.missed(now.Add(time.Second)) {
		t.Fatal("late reply left an outstanding miss")
	}
	if w.pending {
		t.Fatal("late reply left the request pending")
	}
}

func TestAckWatchChallengeThenAssign(t *testing.T) {
	w := newAckWatch(20*time.Millisecond, time.Minute)
	defer w.stop()

	// The challenge counts as the server responding to the auth request:
	// replying clears the pending state, and the answer is awaited again.
	w.sent()
	w.replied()
	if w.missed(time.Now()) {
		t.Fatal("challenge response was reported as a miss")
	}
	w.sent()
	w.replied()
	if w.missed(time.Now()) {
		t.Fatal("assign response was reported as a miss")
	}
}

func TestAckWatchNewSendAfterOutageLogsAgain(t *testing.T) {
	const throttle = time.Minute
	const timeout = 20 * time.Millisecond
	w := newAckWatch(timeout, throttle)
	defer w.stop()

	now := time.Now()
	w.sent()
	fireAck(t, w)
	if !w.missed(now) {
		t.Fatal("first miss was suppressed")
	}
	// A reply clears state, so a new send after the outage logs immediately
	// instead of staying throttled by the earlier miss.
	w.replied()
	w.sent()
	fireAck(t, w)
	if !w.missed(now.Add(time.Second)) {
		t.Fatal("new send after an outage was suppressed")
	}
}

func TestAckWatchTimerFires(t *testing.T) {
	w := newAckWatch(20*time.Millisecond, time.Minute)
	defer w.stop()

	w.sent()
	fireAck(t, w)
}

func TestAckWatchRepeatedSendsWhilePendingKeepDeadline(t *testing.T) {
	const timeout = 60 * time.Millisecond
	w := newAckWatch(timeout, time.Minute)
	defer w.stop()

	// Simulate a beat interval shorter than the ack timeout: each send while
	// the first request is still pending must not push the deadline out.
	start := time.Now()
	w.sent()
	for time.Since(start) < timeout/2 {
		w.sent()
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-w.C():
		if elapsed := time.Since(start); elapsed > 2*timeout {
			t.Fatalf("ack timer fired after %v, want about %v", elapsed, timeout)
		}
	case <-time.After(3 * timeout):
		t.Fatalf("ack timer did not fire at the original deadline")
	}
	if !w.missed(time.Now()) {
		t.Fatal("miss was suppressed")
	}
	if w.pending {
		t.Fatal("missed request is still pending")
	}

	// Once the miss has cleared pending, a later send re-arms the timer.
	sentAt := time.Now()
	w.sent()
	select {
	case <-w.C():
		if elapsed := time.Since(sentAt); elapsed > timeout+40*time.Millisecond {
			t.Fatalf("ack timer after miss fired after %v, want about %v", elapsed, timeout)
		}
	case <-time.After(4 * timeout):
		t.Fatal("ack timer did not re-arm after miss")
	}
}

func TestAckWatchSendAfterReplyRearms(t *testing.T) {
	const timeout = 40 * time.Millisecond
	w := newAckWatch(timeout, time.Minute)
	defer w.stop()

	w.sent()
	time.Sleep(timeout / 4)
	w.replied()
	// A send after a reply must start a fresh full timeout.
	sentAt := time.Now()
	w.sent()
	select {
	case <-w.C():
		if elapsed := time.Since(sentAt); elapsed < timeout-10*time.Millisecond {
			t.Fatalf("ack timer fired early, %v after re-arm (want about %v)", elapsed, timeout)
		}
	case <-time.After(3 * timeout):
		t.Fatal("ack timer did not fire after re-arm")
	}
	if !w.missed(time.Now()) {
		t.Fatal("miss after re-arm was suppressed")
	}
}
