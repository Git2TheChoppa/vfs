package backend_test

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/vfs/pkg/backend"
)

type flakyBackend struct {
	getCalls atomic.Int32
	putCalls atomic.Int32
	failGet  int32
	getErr   error
	putErr   error
	blockFor time.Duration
}

func (f *flakyBackend) Get(ctx context.Context, key string, _ int64) ([]byte, backend.Version, error) {
	n := f.getCalls.Add(1)
	if f.blockFor > 0 && n <= f.failGet {
		t := time.NewTimer(f.blockFor)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-t.C:
		}
	}
	if n <= f.failGet {
		return nil, "", f.getErr
	}
	return []byte("ok"), "v1", nil
}

func (f *flakyBackend) GetRange(context.Context, string, int64, int64) ([]byte, error) {
	return []byte("ok"), nil
}

func (f *flakyBackend) Put(context.Context, string, []byte) error {
	f.putCalls.Add(1)
	return f.putErr
}

func (f *flakyBackend) PutIfAbsent(context.Context, string, []byte) (backend.Version, error) {
	f.putCalls.Add(1)
	return "", f.putErr
}

func (f *flakyBackend) PutIfVersion(context.Context, string, []byte, backend.Version) (backend.Version, error) {
	f.putCalls.Add(1)
	return "", f.putErr
}

func (f *flakyBackend) Delete(context.Context, string) error { return nil }
func (f *flakyBackend) List(context.Context, string) (<-chan backend.Object, <-chan error) {
	ch := make(chan backend.Object)
	errCh := make(chan error)
	close(ch)
	close(errCh)
	return ch, errCh
}
func (f *flakyBackend) Stat(context.Context, string) (int64, error) { return 2, nil }
func (f *flakyBackend) Close() error                                { return nil }
func (f *flakyBackend) String() string                              { return "flaky://test" }

func TestWithRetryRecoversTransientErrors(t *testing.T) {
	fb := &flakyBackend{failGet: 2, getErr: io.ErrUnexpectedEOF}
	rb := backend.WithRetry(fb, backend.RetryConfig{
		MaxAttempts:    4,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	})
	b, ver, err := rb.Get(context.Background(), "pack/00/a", 1024)
	if err != nil {
		t.Fatalf("expected recovery after transient EOF, got %v", err)
	}
	if string(b) != "ok" || ver != "v1" || fb.getCalls.Load() != 3 {
		t.Fatalf("unexpected result b=%q ver=%q calls=%d", b, ver, fb.getCalls.Load())
	}
}

func TestWithRetryNeverRetriesDeterministicSentinels(t *testing.T) {
	for _, sentinel := range []error{backend.ErrNotFound, backend.ErrConflict, backend.ErrTooLarge, backend.ErrKey} {
		fb := &flakyBackend{failGet: 5, getErr: sentinel, putErr: sentinel}
		rb := backend.WithRetry(fb, backend.RetryConfig{
			MaxAttempts:    5,
			InitialBackoff: time.Millisecond,
			IsRetryable:    func(error) bool { return true }, // even an eager predicate must not retry sentinels
		})
		if _, _, err := rb.Get(context.Background(), "head", 1024); !errors.Is(err, sentinel) {
			t.Fatalf("Get: want %v, got %v", sentinel, err)
		}
		if fb.getCalls.Load() != 1 {
			t.Fatalf("Get retried sentinel %v: calls=%d", sentinel, fb.getCalls.Load())
		}
		if _, err := rb.PutIfAbsent(context.Background(), "head", []byte("x")); !errors.Is(err, sentinel) {
			t.Fatalf("PutIfAbsent: want %v, got %v", sentinel, err)
		}
		if fb.putCalls.Load() != 1 {
			t.Fatalf("PutIfAbsent retried sentinel %v: calls=%d", sentinel, fb.putCalls.Load())
		}
	}
}

func TestWithRetryAppliesPerAttemptTimeoutAndRecovers(t *testing.T) {
	fb := &flakyBackend{failGet: 1, blockFor: 200 * time.Millisecond}
	rb := backend.WithRetry(fb, backend.RetryConfig{
		MaxAttempts:    3,
		InitialBackoff: time.Millisecond,
		RequestTimeout: 15 * time.Millisecond,
	})
	b, _, err := rb.Get(context.Background(), "meta/aa/bb", 1024)
	if err != nil || string(b) != "ok" || fb.getCalls.Load() != 2 {
		t.Fatalf("expected retry after per-attempt timeout, got b=%q err=%v calls=%d", b, err, fb.getCalls.Load())
	}
}
