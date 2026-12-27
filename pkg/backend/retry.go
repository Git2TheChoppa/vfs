package backend

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// RetryConfig configures event-driven exponential backoff retries for transient
// backend errors and optional per-attempt request timeouts (SPECIFICATION 11.2).
type RetryConfig struct {
	// MaxAttempts is the total number of attempts per call (including the first).
	// Values <= 0 default to 5.
	MaxAttempts int

	// InitialBackoff is the base delay before the second attempt.
	// Values <= 0 default to 100ms.
	InitialBackoff time.Duration

	// MaxBackoff caps the exponential delay between attempts.
	// Values <= 0 default to 5s.
	MaxBackoff time.Duration

	// RequestTimeout, when positive, applies a per-attempt deadline so a stalled
	// object store cannot hang callers indefinitely.
	RequestTimeout time.Duration

	// IsRetryable optionally overrides transient error classification.
	// Deterministic sentinels (ErrNotFound, ErrConflict, ErrTooLarge, ErrKey)
	// and caller context cancellation are never retried.
	IsRetryable func(error) bool
}

// WithRetry wraps b with bounded exponential backoff retries and optional
// per-attempt request deadlines. Waits use time.NewTimer and ctx.Done() with
// zero busy polling.
func WithRetry(b Backend, cfg RetryConfig) Backend {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 100 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Second
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if cfg.IsRetryable == nil {
		cfg.IsRetryable = defaultRetryable
	}
	return &retryBackend{be: b, cfg: cfg}
}

type retryBackend struct {
	be  Backend
	cfg RetryConfig
}

func defaultRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrConflict) ||
		errors.Is(err, ErrTooLarge) ||
		errors.Is(err, ErrKey) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	// Caller-provided Retryable interface (e.g., HTTP 429/5xx wrappers).
	var temp interface{ Temporary() bool }
	if errors.As(err, &temp) && temp.Temporary() {
		return true
	}
	return false
}

func (r *retryBackend) attemptCtx(parent context.Context) (context.Context, context.CancelFunc) {
	if r.cfg.RequestTimeout <= 0 {
		return parent, func() {}
	}
	return context.WithTimeout(parent, r.cfg.RequestTimeout)
}

func (r *retryBackend) shouldRetry(parent context.Context, err error, attempt int) bool {
	if err == nil || attempt >= r.cfg.MaxAttempts {
		return false
	}
	if parent.Err() != nil {
		return false
	}
	if errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrConflict) ||
		errors.Is(err, ErrTooLarge) ||
		errors.Is(err, ErrKey) {
		return false
	}
	// A per-attempt timeout when the parent context is still alive is retryable.
	if r.cfg.RequestTimeout > 0 && errors.Is(err, context.DeadlineExceeded) && parent.Err() == nil {
		return true
	}
	return r.cfg.IsRetryable(err)
}

func (r *retryBackend) waitBackoff(ctx context.Context, attempt int) error {
	shift := min(attempt-1, 16)
	base := r.cfg.InitialBackoff << shift
	if base > r.cfg.MaxBackoff || base <= 0 {
		base = r.cfg.MaxBackoff
	}
	// Equal jitter in [base/2, base] to spread thundering herds.
	half := base / 2
	delay := base
	if half > 0 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err == nil {
			jitter := time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(half))
			delay = half + jitter
		}
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *retryBackend) Get(ctx context.Context, key string, max int64) ([]byte, Version, error) {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		b, ver, err := r.be.Get(actx, key, max)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return b, ver, err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return nil, "", werr
		}
	}
}

func (r *retryBackend) GetRange(ctx context.Context, key string, off, n int64) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		b, err := r.be.GetRange(actx, key, off, n)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return b, err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return nil, werr
		}
	}
}

func (r *retryBackend) Put(ctx context.Context, key string, data []byte) error {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		err := r.be.Put(actx, key, data)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return werr
		}
	}
}

func (r *retryBackend) PutIfAbsent(ctx context.Context, key string, data []byte) (Version, error) {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		ver, err := r.be.PutIfAbsent(actx, key, data)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return ver, err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return "", werr
		}
	}
}

func (r *retryBackend) PutIfVersion(ctx context.Context, key string, data []byte, v Version) (Version, error) {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		ver, err := r.be.PutIfVersion(actx, key, data, v)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return ver, err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return "", werr
		}
	}
}

func (r *retryBackend) Delete(ctx context.Context, key string) error {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		err := r.be.Delete(actx, key)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return werr
		}
	}
}

func (r *retryBackend) Stat(ctx context.Context, key string) (int64, error) {
	for attempt := 1; ; attempt++ {
		actx, cancel := r.attemptCtx(ctx)
		sz, err := r.be.Stat(actx, key)
		cancel()
		if !r.shouldRetry(ctx, err, attempt) {
			return sz, err
		}
		if werr := r.waitBackoff(ctx, attempt); werr != nil {
			return 0, werr
		}
	}
}

func (r *retryBackend) List(ctx context.Context, prefix string) (<-chan Object, <-chan error) {
	return r.be.List(ctx, prefix)
}

func (r *retryBackend) Close() error   { return r.be.Close() }
func (r *retryBackend) String() string { return r.be.String() }
