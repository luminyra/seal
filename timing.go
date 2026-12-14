package seal

import (
	"context"
	"time"
)

// TimingFloor starts counting d and returns a function that waits for the
// rest of it, so that a response takes at least d whichever way it went.
// Use it where timing would reveal a secret, such as whether an account
// exists: start the floor first, do the work, then wait before answering.
//
//	wait := seal.TimingFloor(400 * time.Millisecond)
//	err := sendResetLink(ctx, email) // fast for an unknown address
//	if waitErr := wait(ctx); waitErr != nil {
//		return waitErr
//	}
//
// The wait returns nil at once if d has already passed, and the cause of ctx
// if ctx ends first. It may be called more than once. Pick d above the
// slowest path's usual duration, such as the 99th percentile of the path
// that hashes a password or sends an email; work that takes longer than d
// still shows.
func TimingFloor(d time.Duration) func(context.Context) error {
	deadline := time.Now().Add(d)
	return func(ctx context.Context) error {
		rest := time.Until(deadline)
		if rest <= 0 {
			return nil
		}
		t := time.NewTimer(rest)
		defer t.Stop()
		select {
		case <-t.C:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}
