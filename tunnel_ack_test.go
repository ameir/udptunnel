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
