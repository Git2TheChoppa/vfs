package vfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"lux.network/age"

	"hanzo.ai/vfs/internal/storetest"
	"hanzo.ai/vfs/pkg/backend"
	"hanzo.ai/vfs/pkg/fence"
)

func gcTestCipher(t *testing.T) Cipher {
	t.Helper()
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return Hybrid(k)
}

func gcTestCfg(be backend.Backend, c Cipher, round uint64) Config {
	return Config{
		Backend:         be,
		Cipher:          c,
		Round:           round,
		Journal:         storetest.Journals(),
		JournalCapacity: 64 << 20,
		Disk:            storetest.Disk,
	}
}

// timedBackend wraps a backend so tests can deterministically control the
// store's own clock (Object.Modified) without sleeping.
type timedBackend struct {
	backend.Backend
	mu     sync.Mutex
	now    time.Time
	mods   map[string]time.Time
	onList func(prefix string) // optional hook fired during List to simulate concurrent commits
}

func newTimedBackend(be backend.Backend, start time.Time) *timedBackend {
	return &timedBackend{
		Backend: be,
		now:     start,
		mods:    map[string]time.Time{},
	}
}

func (t *timedBackend) advance(d time.Duration) {
	t.mu.Lock()
	t.now = t.now.Add(d)
	t.mu.Unlock()
}

func (t *timedBackend) stamp(key string) {
	t.mu.Lock()
	// Simulate S3's whole-second truncation.
	t.mods[key] = t.now.Truncate(time.Second)
	t.mu.Unlock()
}

func (t *timedBackend) Put(ctx context.Context, key string, data []byte) error {
	if err := t.Backend.Put(ctx, key, data); err != nil {
		return err
	}
	t.stamp(key)
	return nil
}

func (t *timedBackend) PutIfAbsent(ctx context.Context, key string, data []byte) (backend.Version, error) {
	v, err := t.Backend.PutIfAbsent(ctx, key, data)
	if err == nil {
		t.stamp(key)
	}
	return v, err
}

func (t *timedBackend) PutIfVersion(ctx context.Context, key string, data []byte, ver backend.Version) (backend.Version, error) {
	v, err := t.Backend.PutIfVersion(ctx, key, data, ver)
	if err == nil {
		t.stamp(key)
	}
	return v, err
}

func (t *timedBackend) Delete(ctx context.Context, key string) error {
	if err := t.Backend.Delete(ctx, key); err != nil {
		return err
	}
	t.mu.Lock()
	delete(t.mods, key)
	t.mu.Unlock()
	return nil
}

func (t *timedBackend) List(ctx context.Context, prefix string) (<-chan backend.Object, <-chan error) {
	t.mu.Lock()
	hook := t.onList
	t.mu.Unlock()
	if hook != nil {
		hook(prefix)
	}
	srcObjs, srcErr := t.Backend.List(ctx, prefix)
	out := make(chan backend.Object, 64)
	errCh := make(chan error, 1)
	go func() {
		defer close(out)
		defer close(errCh)
		for obj := range srcObjs {
			t.mu.Lock()
			if m, ok := t.mods[obj.Key]; ok {
				obj.Modified = m
			}
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case out <- obj:
			}
		}
		if err := <-srcErr; err != nil {
			errCh <- err
		}
	}()
	return out, errCh
}

func TestCollectReclaimsUnreferencedAndPreservesLive(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tb := newTimedBackend(storetest.NewMem(), start)
	c := gcTestCipher(t)
	cfg := gcTestCfg(tb, c, 1)

	if err := Create(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	v, err := Attach(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Write a chunked file (> 16 KiB small threshold) and flush to produce shards + packs.
	big1 := make([]byte, 128<<10)
	_, _ = rand.Read(big1)
	f1, err := v.Create(ctx, RootInode, "old.bin", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := v.Open(ctx, f1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h1.WriteAt(ctx, big1, 0); err != nil {
		t.Fatal(err)
	}
	if err := h1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	// Store an extension object and an unknown-shaped key under meta/ — GC must NEVER delete either.
	if err := v.PutExt(ctx, "trace", []byte("k1"), []byte("keep-me")); err != nil {
		t.Fatal(err)
	}
	if err := tb.Put(ctx, "meta/not-a-shard", []byte("foreign")); err != nil {
		t.Fatal(err)
	}
	// Simulate an unreferenced pack left behind by a crashed/fenced writer whose Head never landed.
	orphanPack := packKey(packID{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	if err := tb.Put(ctx, orphanPack, bytes.Repeat([]byte{0xab}, 4096)); err != nil {
		t.Fatal(err)
	}

	// Replace old.bin with keep.bin so old.bin's shards become unreachable, and
	// run CompactFragmentedPacks to drop dead chunk-table records from old.bin.
	tb.advance(5 * time.Minute)
	if err := v.Remove(ctx, RootInode, "old.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := CompactFragmentedPacks(ctx, v, 0.5); err != nil {
		t.Fatal(err)
	}
	big2 := make([]byte, 128<<10)
	_, _ = rand.Read(big2)
	f2, err := v.Create(ctx, RootInode, "keep.bin", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := v.Open(ctx, f2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h2.WriteAt(ctx, big2, 0); err != nil {
		t.Fatal(err)
	}
	if err := h2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	// Before grace passes (only 5m old vs 1h grace), nothing should be deleted.
	repEarly, err := Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if repEarly.DeletedShards != 0 || repEarly.DeletedPacks != 0 {
		t.Fatalf("expected 0 deletions within grace window, got %+v", repEarly)
	}
	if repEarly.KeptGrace == 0 {
		t.Fatalf("expected unreferenced objects spared by grace, got %+v", repEarly)
	}
	if repEarly.SkippedUnknown != 1 {
		t.Fatalf("expected 1 skipped unknown key, got %d", repEarly.SkippedUnknown)
	}

	// Advance store clock past grace + 1s granularity pad.
	tb.advance(2 * time.Hour)

	// DryRun reports reclaimable objects without deleting them.
	dry, err := Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if dry.DeletedShards == 0 || dry.DeletedPacks == 0 || dry.ReclaimedBytes == 0 {
		t.Fatalf("expected dry-run to find dead shards & packs, got %+v", dry)
	}

	// Real sweep deletes the exact same set.
	rep, err := Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DeletedShards != dry.DeletedShards || rep.DeletedPacks != dry.DeletedPacks || rep.ReclaimedBytes != dry.ReclaimedBytes {
		t.Fatalf("sweep mismatch vs dry-run: sweep=%+v dry=%+v", rep, dry)
	}

	// Verify the live Volume is 100% intact and readable after GC!
	ro, err := Open(ctx, Config{Backend: tb, Cipher: c})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	vr, err := ro.Verify(ctx, VerifyOptions{All: true})
	if err != nil || !vr.OK() {
		t.Fatalf("verify after GC failed: err=%v report=%+v", err, vr)
	}
	got, err := ro.GetExt(ctx, "trace", []byte("k1"))
	if err != nil || !bytes.Equal(got, []byte("keep-me")) {
		t.Fatalf("extension object damaged by GC: got=%q err=%v", got, err)
	}
	if _, err := tb.Stat(ctx, "meta/not-a-shard"); err != nil {
		t.Fatalf("unknown key under meta/ was deleted by GC: %v", err)
	}
	rh, err := ro.Open(ctx, f2.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	buf := make([]byte, len(big2))
	if _, err := rh.ReadAt(ctx, buf, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, big2) {
		t.Fatal("live file bytes changed after GC")
	}

	// A second GC pass finds nothing left to reclaim.
	rep2, err := Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.DeletedShards != 0 || rep2.DeletedPacks != 0 || rep2.KeptGrace != 0 {
		t.Fatalf("expected clean second GC pass, got %+v", rep2)
	}
}

func TestCollectMarksHeadReadAfterListing(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tb := newTimedBackend(storetest.NewMem(), start)
	c := gcTestCipher(t)
	cfg := gcTestCfg(tb, c, 1)

	if err := Create(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	v, err := Attach(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Commit an initial file so the Volume is non-empty.
	f1, err := v.Create(ctx, RootInode, "a.bin", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := v.Open(ctx, f1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h1.WriteAt(ctx, bytes.Repeat([]byte{0x11}, 96<<10), 0); err != nil {
		t.Fatal(err)
	}
	_ = h1.Close()
	if err := v.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	// Simulate a commit landing during listing of "pack/", even with a backdated
	// timestamp older than cutoff. Because Collect reads Head AFTER listing,
	// the new commit's objects MUST be marked and preserved!
	var once sync.Once
	tb.mu.Lock()
	tb.onList = func(prefix string) {
		if prefix != "pack/" {
			return
		}
		once.Do(func() {
			// Temporarily backdate store clock so objects look old if unmarked.
			tb.mu.Lock()
			saved := tb.now
			tb.now = start.Add(-24 * time.Hour)
			tb.mu.Unlock()

			f2, err := v.Create(ctx, RootInode, "midlist.bin", 0o644)
			if err == nil {
				if h2, err := v.Open(ctx, f2.ID); err == nil {
					_, _ = h2.WriteAt(ctx, bytes.Repeat([]byte{0x22}, 96<<10), 0)
					_ = h2.Close()
					_ = v.Flush(ctx)
				}
			}

			tb.mu.Lock()
			tb.now = saved
			tb.mu.Unlock()
		})
	}
	tb.mu.Unlock()

	tb.advance(2 * time.Hour)
	if _, err := Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour}); err != nil {
		t.Fatal(err)
	}
	ro, err := Open(ctx, Config{Backend: tb, Cipher: c})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	vr, err := ro.Verify(ctx, VerifyOptions{All: true})
	if err != nil || !vr.OK() {
		t.Fatalf("commit landing during listing was damaged by GC: err=%v report=%+v", err, vr)
	}
}

func TestCollectRefusesUnknownNeedsBits(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tb := newTimedBackend(storetest.NewMem(), start)
	c := gcTestCipher(t)
	cfg := gcTestCfg(tb, c, 1)

	if err := Create(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	// Plant an old unreferenced pack to verify GC deletes nothing when refusing.
	deadPack := packKey(packID{0xaa, 0xbb, 0xcc})
	if err := tb.Put(ctx, deadPack, []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	// Rewrite Head with future Needs bit 1 (snapshots) set so a collector that
	// does not know snapshots MUST fail closed with ErrNeeds.
	f := fence.New(tb, maxHead)
	payload, _, err := f.Get(ctx, headKey)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := unseal(c, headAAD(tb.String()), payload)
	if err != nil {
		t.Fatal(err)
	}
	head, err := unmarshalHead(plain)
	if err != nil {
		t.Fatal(err)
	}
	var w writer
	w.uvarint(1) // tag 1 (snapshots)
	w.bytes([]byte("future"))
	head.Needs |= 1 << 1
	head.Tail = string(w.b)
	sealed, err := seal(c, headAAD(tb.String()), head.marshal())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Put(ctx, headKey, sealed, 2); err != nil {
		t.Fatal(err)
	}

	tb.advance(2 * time.Hour)
	_, err = Collect(ctx, Config{Backend: tb, Cipher: c}, CollectOptions{Grace: time.Hour})
	if !errors.Is(err, ErrNeeds) {
		t.Fatalf("expected ErrNeeds, got %v", err)
	}
	if _, err := tb.Stat(ctx, deadPack); err != nil {
		t.Fatalf("GC deleted object despite ErrNeeds refusal: %v", err)
	}
}
