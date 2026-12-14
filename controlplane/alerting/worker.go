package alerting

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// job is one message waiting to go to a channel.
type job struct {
	msg       Message
	attempt   int
	notBefore time.Time
}

// worker sends one channel's messages in order, at its rate, retrying what
// failed for a reason that may pass. Its queue is bounded: past QueueSize
// the oldest message is dropped, counted and recorded.
type worker struct {
	n       *Notifier
	id      string
	typ     string
	limiter *rate.Limiter
	mu      sync.Mutex
	queue   []job
	wake    chan struct{}
	done    chan struct{}
	stopped chan struct{}
}

func (n *Notifier) startWorker(id, typ string) *worker {
	w := &worker{
		n: n, id: id, typ: typ,
		limiter: rate.NewLimiter(rate.Every(time.Minute/time.Duration(n.PerMinute)), 1),
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
		stopped: make(chan struct{}),
	}
	n.workers[id] = w
	ctx := n.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go w.run(ctx)
	return w
}

func (w *worker) enqueue(j job) {
	w.mu.Lock()
	if len(w.queue) >= w.n.QueueSize {
		old := w.queue[0]
		w.queue = w.queue[1:]
		droppedTotal.WithLabelValues(w.typ, "queue-full").Inc()
		w.n.history.add(Delivery{Time: time.Now(), Channel: w.id, Type: w.typ, Category: old.msg.Category,
			Alerts: len(old.msg.Firing) + len(old.msg.Resolved) + old.msg.Omitted, Result: ResultDropped,
			Detail: "the channel's queue was full; the oldest message was dropped"})
	}
	w.queue = append(w.queue, j)
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *worker) stop() {
	select {
	case <-w.done:
	default:
		close(w.done)
	}
}

// next takes the first job that is due, or says how long until one is.
func (w *worker) next(now time.Time) (job, time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	wait := time.Duration(-1)
	for i, j := range w.queue {
		if !j.notBefore.After(now) {
			w.queue = append(w.queue[:i], w.queue[i+1:]...)
			return j, 0, true
		}
		if d := j.notBefore.Sub(now); wait < 0 || d < wait {
			wait = d
		}
	}
	return job{}, wait, false
}

func (w *worker) run(ctx context.Context) {
	defer close(w.stopped)
	for {
		j, wait, ok := w.next(time.Now())
		if !ok {
			var t *time.Timer
			var timer <-chan time.Time
			if wait >= 0 {
				t = time.NewTimer(wait)
				timer = t.C
			}
			stop := false
			select {
			case <-ctx.Done():
				stop = true
			case <-w.done:
				stop = true
			case <-w.wake:
			case <-timer:
			}
			if t != nil {
				t.Stop()
			}
			if stop {
				return
			}
			continue
		}
		if err := w.limiter.Wait(ctx); err != nil {
			return
		}
		select {
		case <-w.done:
			return
		default:
		}
		w.deliver(ctx, j)
	}
}

// deliver sends a job once, with the channel's settings as they are now.
func (w *worker) deliver(ctx context.Context, j job) {
	c, sec, enabled := w.n.channel(w.id)
	if !enabled {
		return
	}
	err := w.n.senders.send(ctx, c, sec, j.msg)
	if err != nil && retryable(err) && j.attempt < len(w.n.Backoff) {
		d := w.n.Backoff[j.attempt]
		// Jitter of up to a fifth, so that channels failing together do
		// not retry together.
		d += time.Duration(rand.Int64N(int64(d)/5 + 1))
		w.n.record(time.Now(), c, j.msg, err, j.attempt+1, true)
		j.attempt++
		j.notBefore = time.Now().Add(d)
		w.mu.Lock()
		w.queue = append(w.queue, j)
		w.mu.Unlock()
		return
	}
	w.n.record(time.Now(), c, j.msg, err, j.attempt+1, false)
}

// sendError is a delivery that failed, saying whether trying again may
// help.
type sendError struct {
	msg   string
	retry bool
	code  string
}

func (e *sendError) Error() string { return e.msg }

func retryable(err error) bool {
	var se *sendError
	if errors.As(err, &se) {
		return se.retry
	}
	// The network: a timeout, a refused or broken connection. A destination
	// refused by the guard is never tried again.
	return !errors.Is(err, ErrNotAllowed)
}
