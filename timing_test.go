package seal

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestTimingFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		wait := TimingFloor(time.Second)
		time.Sleep(400 * time.Millisecond)
		if err := wait(t.Context()); err != nil || time.Since(start) != time.Second {
			t.Fatalf("waited until %v, %v; want 1s", time.Since(start), err)
		}
		// Once the floor has passed, a wait returns at once, even after
		// the context ended.
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		if err := wait(gone); err != nil || time.Since(start) != time.Second {
			t.Fatalf("second wait until %v, %v", time.Since(start), err)
		}

		// Work slower than the floor is not delayed further.
		start = time.Now()
		wait = TimingFloor(time.Second)
		time.Sleep(3 * time.Second)
		if err := wait(t.Context()); err != nil || time.Since(start) != 3*time.Second {
			t.Fatalf("slow work waited until %v, %v", time.Since(start), err)
		}

		cause := errors.New("client went away")
		ctx, cancelCause := context.WithCancelCause(t.Context())
		wait = TimingFloor(time.Second)
		time.AfterFunc(100*time.Millisecond, func() { cancelCause(cause) })
		start = time.Now()
		if err := wait(ctx); !errors.Is(err, cause) || time.Since(start) != 100*time.Millisecond {
			t.Fatalf("cancelled wait = %v after %v", err, time.Since(start))
		}
		if err := TimingFloor(time.Second)(gone); !errors.Is(err, context.Canceled) {
			t.Fatalf("wait on an ended context = %v", err)
		}
	})
}
