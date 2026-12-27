package vfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/vfs/internal/blake3"
	"hanzo.ai/vfs/pkg/backend"
	"hanzo.ai/vfs/pkg/fence"
)

const (
	// defaultGCGrace is the default minimum age an unreferenced object must reach
	// (by the store's own clock) before Collect may delete it.
	defaultGCGrace = time.Hour

	// storeClockGranularityPad accounts for S3 LastModified whole-second truncation
	// (SPECIFICATION 11.1): an object written at 12.9s is listed at 12.0s and looks
	// up to one second older than it is, so the cutoff always adds at least 1s.
	storeClockGranularityPad = time.Second

	defaultGCConcurrency = 8
	maxGCConcurrency     = 64
)

// CollectOptions configures an online mark-and-sweep garbage collection pass
// over unreferenced shards and packs (SPECIFICATION 11.1).
type CollectOptions struct {
	// Grace is the minimum age of an unreferenced object before deletion,
	// measured against the store's own clock (never local wall time). An extra
	// 1s granularity pad is always added for S3 LastModified truncation.
	// Zero defaults to 1 hour. Negative values are rejected.
	Grace time.Duration

	// DryRun computes the full mark-and-sweep report without calling Delete.
	DryRun bool

	// Concurrency bounds parallel Delete requests. Zero defaults to 8.
	Concurrency int
}

// CollectReport summarizes an online mark-and-sweep collection pass.
type CollectReport struct {
	StoreNow       time.Time // store clock learned from a probe object's listing
	Cutoff         time.Time // unmarked objects strictly older than this were eligible
	HeadSeq        uint64    // Head.Seq read after listing, used for the mark phase
	Scanned        int       // total objects listed under meta/ and pack/
	MarkedShards   int       // reachable shards referenced by Head
	MarkedPacks    int       // reachable packs referenced by Head
	DeletedShards  int       // unreferenced shards deleted (or eligible in DryRun)
	DeletedPacks   int       // unreferenced packs deleted (or eligible in DryRun)
	ReclaimedBytes int64     // bytes reclaimed (or reclaimable in DryRun)
	KeptGrace      int       // unmarked meta/ or pack/ objects spared by the grace window
	SkippedUnknown int       // objects under meta/ or pack/ not matching §3 key shape
}

// Collect runs one online mark-and-sweep garbage collection pass against a
// Volume (SPECIFICATION 11.1). It is safe to run alongside live writers:
//
//  1. It learns the store's own clock by writing, listing, and removing a probe
//     object — never using local wall time.
//  2. It lists candidate objects under meta/ and pack/ BEFORE reading Head.
//  3. It reads and unseals Head AFTER listing, refusing unknown Needs bits
//     (ErrNeeds, e.g. future snapshots or shared base layers).
//  4. It marks every shard and pack reachable from Head.Root, failing closed on
//     any missing or corrupt shard before deleting anything.
//  5. It deletes only unmarked objects matching §3's exact meta/ or pack/ key
//     shape whose store LastModified is strictly before storeNow-(Grace+1s).
//     It never touches head, ext/, or unknown keys.
func Collect(ctx context.Context, cfg Config, opts CollectOptions) (*CollectReport, error) {
	if opts.Grace < 0 {
		return nil, fmt.Errorf("%w: grace must be non-negative", fs.ErrInvalid)
	}
	cfg, err := cfg.valid()
	if err != nil {
		return nil, err
	}
	grace := opts.Grace
	if grace == 0 {
		grace = defaultGCGrace
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = defaultGCConcurrency
	}
	if workers > maxGCConcurrency {
		workers = maxGCConcurrency
	}

	storeNow, err := probeStoreClock(ctx, cfg.Backend)
	if err != nil {
		return nil, fmt.Errorf("vfs: gc store clock: %w", err)
	}

	// List candidate objects BEFORE reading Head so any commit that lands
	// during listing is present in the Head we mark from (SPECIFICATION 11.1).
	candidates, unknown, err := listGCCandidates(ctx, cfg.Backend)
	if err != nil {
		return nil, fmt.Errorf("vfs: gc list: %w", err)
	}

	// Read Head AFTER listing. parseHead enforces ErrNeeds on unknown feature bits.
	f := fence.New(cfg.Backend, maxHead)
	payload, _, err := f.Get(ctx, headKey)
	if err != nil {
		return nil, fmt.Errorf("vfs: gc read head: %w", err)
	}
	plainHead, err := unseal(cfg.Cipher, headAAD(cfg.Backend.String()), payload)
	if err != nil {
		return nil, fmt.Errorf("vfs: gc open head: %w", err)
	}
	head, err := unmarshalHead(plainHead)
	if err != nil {
		return nil, err
	}

	// Mark all shards and packs reachable from head.Root. Fail closed on any fault.
	markedShards, markedPacks, err := markReachable(ctx, cfg.Backend, cfg.Cipher, head)
	if err != nil {
		return nil, err
	}

	cutoff := storeNow.Add(-(grace + storeClockGranularityPad))
	rep := &CollectReport{
		StoreNow:       storeNow,
		Cutoff:         cutoff,
		HeadSeq:        head.Seq,
		Scanned:        len(candidates) + unknown,
		MarkedShards:   len(markedShards),
		MarkedPacks:    len(markedPacks),
		SkippedUnknown: unknown,
	}

	var toDelete []gcCandidate
	for _, cand := range candidates {
		if cand.isShard {
			if _, ok := markedShards[cand.obj.Key]; ok {
				continue
			}
		} else {
			if _, ok := markedPacks[cand.obj.Key]; ok {
				continue
			}
		}
		if cand.obj.Modified.IsZero() || !cand.obj.Modified.Before(cutoff) {
			rep.KeptGrace++
			continue
		}
		toDelete = append(toDelete, cand)
	}

	if opts.DryRun || len(toDelete) == 0 {
		for _, cand := range toDelete {
			if cand.isShard {
				rep.DeletedShards++
			} else {
				rep.DeletedPacks++
			}
			rep.ReclaimedBytes += cand.obj.Size
		}
		return rep, nil
	}

	deletedShards, deletedPacks, reclaimed, err := sweepCandidates(ctx, cfg.Backend, toDelete, workers)
	rep.DeletedShards = deletedShards
	rep.DeletedPacks = deletedPacks
	rep.ReclaimedBytes = reclaimed
	return rep, err
}

type gcCandidate struct {
	obj     backend.Object
	isShard bool
}

func probeStoreClock(ctx context.Context, be backend.Backend) (time.Time, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return time.Time{}, err
	}
	probeKey := "gc/" + hex.EncodeToString(raw[:])
	if err := be.Put(ctx, probeKey, []byte("gc-clock-probe")); err != nil {
		return time.Time{}, err
	}
	defer func() {
		// Best-effort cleanup of the ephemeral clock probe using a detached context
		// bounded by a short timeout so a cancelled caller does not leak probe keys.
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = be.Delete(cleanCtx, probeKey)
	}()

	objs, errCh := be.List(ctx, probeKey)
	var storeNow time.Time
	for obj := range objs {
		if obj.Key == probeKey {
			storeNow = obj.Modified
		}
	}
	if err := <-errCh; err != nil {
		return time.Time{}, err
	}
	if storeNow.IsZero() {
		return time.Time{}, errors.New("store did not report modification time for clock probe")
	}
	return storeNow, nil
}

func listGCCandidates(ctx context.Context, be backend.Backend) ([]gcCandidate, int, error) {
	var out []gcCandidate
	var unknown int

	for _, prefix := range []string{"meta/", "pack/"} {
		objs, errCh := be.List(ctx, prefix)
		for obj := range objs {
			switch {
			case isShardKey(obj.Key):
				out = append(out, gcCandidate{obj: obj, isShard: true})
			case isPackKey(obj.Key):
				out = append(out, gcCandidate{obj: obj, isShard: false})
			default:
				unknown++
			}
		}
		if err := <-errCh; err != nil {
			return nil, 0, err
		}
	}
	return out, unknown, nil
}

func markReachable(ctx context.Context, be backend.Backend, c Cipher, head Head) (map[string]struct{}, map[string]struct{}, error) {
	markedShards := map[string]struct{}{}
	markedPacks := map[string]struct{}{}
	seen := map[ref]struct{}{}
	aad := shardAAD(head.ID)

	var walk func(rf ref) error
	walk = func(rf ref) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rf == none {
			return nil
		}
		if _, ok := seen[rf]; ok {
			return nil
		}
		seen[rf] = struct{}{}

		key := shardKey(rf)
		sealed, _, err := be.Get(ctx, key, maxShard)
		if err != nil {
			if errors.Is(err, backend.ErrNotFound) {
				return fmt.Errorf("%w: gc mark missing shard %s", ErrCorrupt, key)
			}
			return fmt.Errorf("vfs: gc mark read shard %s: %w", key, err)
		}
		if blake3.Sum(sealed) != rf {
			return fmt.Errorf("%w: gc mark shard %s does not hash to its name", ErrCorrupt, key)
		}
		plain, err := unseal(c, aad, sealed)
		if err != nil {
			return fmt.Errorf("%w: gc mark open shard %s: %v", ErrCorrupt, key, err)
		}
		n, err := decodeNode(plain)
		if err != nil {
			return fmt.Errorf("%w: gc mark decode shard %s: %v", ErrCorrupt, key, err)
		}
		markedShards[key] = struct{}{}

		if n.level > 0 {
			for _, val := range n.vals {
				var child ref
				copy(child[:], val)
				if err := walk(child); err != nil {
					return err
				}
			}
			return nil
		}
		for i, k := range n.keys {
			if len(k) == 1+len(chunkID{}) && k[0] == tChunk {
				w, err := decodeWhere(n.vals[i])
				if err != nil {
					return fmt.Errorf("%w: gc mark chunk record in %s: %v", ErrCorrupt, key, err)
				}
				markedPacks[packKey(w.pack)] = struct{}{}
			}
		}
		return nil
	}

	if err := walk(head.Root); err != nil {
		return nil, nil, err
	}
	return markedShards, markedPacks, nil
}

func sweepCandidates(ctx context.Context, be backend.Backend, items []gcCandidate, workers int) (int, int, int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		idx           atomic.Int64
		deletedShards atomic.Int64
		deletedPacks  atomic.Int64
		reclaimed     atomic.Int64
		errOnce       sync.Once
		firstErr      error
		wg            sync.WaitGroup
	)

	n := min(workers, len(items))
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= len(items) {
					return
				}
				if err := ctx.Err(); err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				cand := items[i]
				if err := be.Delete(ctx, cand.obj.Key); err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("vfs: gc delete %s: %w", cand.obj.Key, err)
						cancel()
					})
					return
				}
				if cand.isShard {
					deletedShards.Add(1)
				} else {
					deletedPacks.Add(1)
				}
				reclaimed.Add(cand.obj.Size)
			}
		}()
	}
	wg.Wait()
	return int(deletedShards.Load()), int(deletedPacks.Load()), reclaimed.Load(), firstErr
}

// isShardKey checks §3's exact shard key shape: "meta/<2 lower hex>/<64 lower hex>"
// where the 2-hex prefix matches the hash's first two characters.
func isShardKey(k string) bool {
	if !strings.HasPrefix(k, "meta/") {
		return false
	}
	rest := k[len("meta/"):]
	if len(rest) != 2+1+64 || rest[2] != '/' {
		return false
	}
	return isLowerHex(rest[3:]) && rest[:2] == rest[3:5]
}

// isPackKey checks §3's exact pack key shape: "pack/<2 lower hex>/<32 lower hex>"
// where the 2-hex prefix matches the id's first two characters.
func isPackKey(k string) bool {
	if !strings.HasPrefix(k, "pack/") {
		return false
	}
	rest := k[len("pack/"):]
	if len(rest) != 2+1+32 || rest[2] != '/' {
		return false
	}
	return isLowerHex(rest[3:]) && rest[:2] == rest[3:5]
}

func isLowerHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
