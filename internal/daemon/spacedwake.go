package daemon

import "time"

// wakeFloor is the least time between two wake-driven runs of the same kind: a
// relay tick, or a forced fleet-index refresh. A wake bypasses the interval that
// normally throttles the work, so without a floor a server that sends wakes
// continuously makes the daemon call it, or rewrite a cache, without pause.
const wakeFloor = time.Second

// spacedWaker spaces the work one kind of wake runs. The first wake runs it at
// once; wakes inside the floor arm one trailing run at its end, so the last wake
// is never lost and a burst costs two runs. Daemon.Run owns each waker and stops
// it when it returns; a waker starts no goroutine.
type spacedWaker struct {
	last  time.Time
	timer *time.Timer
}

// C is the trailing run's timer channel, nil while none is armed.
func (w *spacedWaker) C() <-chan time.Time {
	if w.timer == nil {
		return nil
	}
	return w.timer.C
}

// wake reports whether to run now. When it does not, a trailing run is armed
// (once) for the end of the floor.
func (w *spacedWaker) wake(now time.Time) bool {
	if w.timer != nil {
		return false
	}
	if w.last.IsZero() || now.Sub(w.last) >= wakeFloor {
		w.last = now
		return true
	}
	w.timer = time.NewTimer(w.last.Add(wakeFloor).Sub(now))
	return false
}

// fired is called when C delivered: the trailing run is due.
func (w *spacedWaker) fired(now time.Time) {
	w.timer, w.last = nil, now
}

func (w *spacedWaker) stop() {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}
