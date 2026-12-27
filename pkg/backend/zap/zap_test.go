package zap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	objectwire "hanzo.ai/s3/s3/wire/object"
	"zap-proto.io/go/rpc"
	"zap-proto.io/go/transport"

	"hanzo.ai/vfs/internal/storetest"
	"hanzo.ai/vfs/pkg/backend"
)

type s3Err struct {
	code   string
	status uint32
	msg    string
}

func (e *s3Err) Error() string     { return fmt.Sprintf("[S3:%s] %s", e.code, e.msg) }
func (e *s3Err) RPCStatus() uint32 { return e.status }

type memObj struct {
	data     []byte
	etag     string
	modified time.Time
}

type memHandler struct {
	mu      sync.Mutex
	objs    map[string]map[string]memObj
	uploads map[string]struct {
		bucket string
		key    string
		parts  map[uint32]memObj
	}
	nextUp   atomic.Uint64
	requests atomic.Int64
}

func newMemHandler(bucket string) *memHandler {
	return &memHandler{
		objs: map[string]map[string]memObj{bucket: {}},
		uploads: map[string]struct {
			bucket string
			key    string
			parts  map[uint32]memObj
		}{},
	}
}

func md5Hex(b []byte) string {
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])
}

func (h *memHandler) GetObject(_, raw []byte) ([]byte, error) {
	h.requests.Add(1)
	req, err := objectwire.WrapGetObjectRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	b, ok := h.objs[req.Bucket()]
	if !ok {
		h.mu.Unlock()
		return nil, &s3Err{code: "NoSuchBucket", status: rpc.StatusNotFound, msg: "no such bucket"}
	}
	o, ok := b[req.Key()]
	h.mu.Unlock()
	if !ok {
		return nil, &s3Err{code: "NoSuchKey", status: rpc.StatusNotFound, msg: "no such key"}
	}
	total := int64(len(o.data))
	if req.HasMaxBytes() && total > req.MaxBytes() {
		return nil, &s3Err{code: "EntityTooLarge", status: 413, msg: "exceeds max_bytes"}
	}
	data := o.data
	var start, end int64
	partial := false
	if req.HasRange() {
		start, end = req.RangeStart(), req.RangeEnd()
		if start < 0 || end < start || (req.ExactRange() && end >= total) || start >= total {
			return nil, &s3Err{code: "InvalidRange", status: 416, msg: "invalid range"}
		}
		if end >= total {
			end = total - 1
		}
		data = o.data[start : end+1]
		partial = true
	}
	return objectwire.NewGetObjectResponse(objectwire.GetObjectResponseInput{
		Data:               data,
		Etag:               o.etag,
		Size:               total,
		LastModifiedUnix:   o.modified.Unix(),
		LastModifiedUnixNs: o.modified.UnixNano(),
		ContentRangeStart:  start,
		ContentRangeEnd:    end,
		IsPartial:          partial,
	}), nil
}

func (h *memHandler) PutObject(_, raw []byte) ([]byte, error) {
	h.requests.Add(1)
	req, err := objectwire.WrapPutObjectRequest(raw)
	if err != nil {
		return nil, err
	}
	data := req.Data()
	if (req.IfMatch() != "" || req.IfNoneMatch() != "") && int64(len(data)) > objectwire.MaxSinglePutBytes {
		return nil, &s3Err{code: "EntityTooLarge", status: 413, msg: "conditional put too large"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.objs[req.Bucket()]
	if !ok {
		return nil, &s3Err{code: "NoSuchBucket", status: rpc.StatusNotFound, msg: "no such bucket"}
	}
	cur, exists := b[req.Key()]
	if req.IfNoneMatch() == "*" && exists {
		return nil, &s3Err{code: "PreconditionFailed", status: 412, msg: "already exists"}
	}
	if im := req.IfMatch(); im != "" {
		if !exists || strings.Trim(cur.etag, `"`) != strings.Trim(im, `"`) {
			return nil, &s3Err{code: "PreconditionFailed", status: 412, msg: "etag mismatch"}
		}
	}
	now := time.Now().UTC()
	copied := append([]byte(nil), data...)
	etag := md5Hex(copied)
	// Ensure version changes even when writing identical bytes back.
	if exists && etag == cur.etag {
		etag = fmt.Sprintf("%s-%d", etag, now.UnixNano())
	}
	b[strings.Clone(req.Key())] = memObj{data: copied, etag: etag, modified: now}
	return objectwire.NewPutObjectResponse(objectwire.PutObjectResponseInput{
		Etag:               etag,
		Size:               int64(len(copied)),
		LastModifiedUnix:   now.Unix(),
		LastModifiedUnixNs: now.UnixNano(),
	}), nil
}

func (h *memHandler) BucketExists(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapBucketExistsRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	_, ok := h.objs[req.Bucket()]
	h.mu.Unlock()
	return objectwire.NewBucketExistsResponse(objectwire.BucketExistsResponseInput{Exists: ok}), nil
}

func (h *memHandler) MakeBucket(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapMakeBucketRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if _, ok := h.objs[req.Bucket()]; !ok {
		h.objs[req.Bucket()] = map[string]memObj{}
	}
	h.mu.Unlock()
	return objectwire.NewMakeBucketResponse(objectwire.MakeBucketResponseInput{Created: true}), nil
}

func (h *memHandler) ListBuckets(_, _ []byte) ([]byte, error) {
	return objectwire.NewListBucketsResponse(objectwire.ListBucketsResponseInput{}), nil
}

func (h *memHandler) RemoveBucket(_, _ []byte) ([]byte, error) {
	return objectwire.NewRemoveBucketResponse(), nil
}

func (h *memHandler) StatObject(_, raw []byte) ([]byte, error) {
	h.requests.Add(1)
	req, err := objectwire.WrapStatObjectRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	b, ok := h.objs[req.Bucket()]
	o, exists := b[req.Key()]
	h.mu.Unlock()
	if !ok {
		return nil, &s3Err{code: "NoSuchBucket", status: rpc.StatusNotFound, msg: "no such bucket"}
	}
	if !exists {
		return nil, &s3Err{code: "NoSuchKey", status: rpc.StatusNotFound, msg: "no such key"}
	}
	return objectwire.NewStatObjectResponse(objectwire.StatObjectResponseInput{
		Key:                req.Key(),
		Etag:               o.etag,
		Size:               int64(len(o.data)),
		LastModifiedUnix:   o.modified.Unix(),
		LastModifiedUnixNs: o.modified.UnixNano(),
	}), nil
}

func (h *memHandler) DeleteObject(_, raw []byte) ([]byte, error) {
	h.requests.Add(1)
	req, err := objectwire.WrapDeleteObjectRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	b, ok := h.objs[req.Bucket()]
	_, exists := b[req.Key()]
	if ok && exists {
		delete(b, req.Key())
	}
	h.mu.Unlock()
	return objectwire.NewDeleteObjectResponse(objectwire.DeleteObjectResponseInput{Deleted: exists}), nil
}

func (h *memHandler) ListObjects(_, raw []byte) ([]byte, error) {
	h.requests.Add(1)
	req, err := objectwire.WrapListObjectsRequest(raw)
	if err != nil {
		return nil, err
	}
	limit := int(req.MaxKeys())
	if limit <= 0 {
		limit = 1000
	}
	h.mu.Lock()
	b, ok := h.objs[req.Bucket()]
	if !ok {
		h.mu.Unlock()
		return nil, &s3Err{code: "NoSuchBucket", status: rpc.StatusNotFound, msg: "no such bucket"}
	}
	var keys []string
	for k := range b {
		if strings.HasPrefix(k, req.Prefix()) && k > req.Marker() {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	truncated := len(keys) > limit
	nextMarker := ""
	if truncated {
		keys = keys[:limit]
		nextMarker = keys[len(keys)-1]
	}
	objs := make([]objectwire.ObjectInfoInput, 0, len(keys))
	for _, k := range keys {
		o := b[k]
		objs = append(objs, objectwire.ObjectInfoInput{
			Key:                k,
			Etag:               o.etag,
			Size:               int64(len(o.data)),
			LastModifiedUnix:   o.modified.Unix(),
			LastModifiedUnixNs: o.modified.UnixNano(),
		})
	}
	h.mu.Unlock()
	return objectwire.NewListObjectsResponse(objectwire.ListObjectsResponseInput{
		Objects:     objs,
		NextMarker:  nextMarker,
		IsTruncated: truncated,
	}), nil
}

func (h *memHandler) CreateMultipartUpload(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapCreateMultipartUploadRequest(raw)
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("up-%d", h.nextUp.Add(1))
	h.mu.Lock()
	h.uploads[id] = struct {
		bucket string
		key    string
		parts  map[uint32]memObj
	}{bucket: strings.Clone(req.Bucket()), key: strings.Clone(req.Key()), parts: map[uint32]memObj{}}
	h.mu.Unlock()
	return objectwire.NewCreateMultipartUploadResponse(objectwire.CreateMultipartUploadResponseInput{UploadId: id}), nil
}

func (h *memHandler) UploadPart(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapUploadPartRequest(raw)
	if err != nil {
		return nil, err
	}
	data := append([]byte(nil), req.Data()...)
	etag := md5Hex(data)
	h.mu.Lock()
	up, ok := h.uploads[req.UploadId()]
	if !ok {
		h.mu.Unlock()
		return nil, &s3Err{code: "NoSuchUpload", status: rpc.StatusNotFound, msg: "no such upload"}
	}
	up.parts[req.PartNumber()] = memObj{data: data, etag: etag, modified: time.Now().UTC()}
	h.mu.Unlock()
	return objectwire.NewUploadPartResponse(objectwire.UploadPartResponseInput{Etag: etag, Size: int64(len(data))}), nil
}

func (h *memHandler) CompleteMultipartUpload(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapCompleteMultipartUploadRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	up, ok := h.uploads[req.UploadId()]
	if !ok {
		return nil, &s3Err{code: "NoSuchUpload", status: rpc.StatusNotFound, msg: "no such upload"}
	}
	var merged []byte
	pl := req.Parts()
	for i := 0; i < pl.Length(); i++ {
		p := objectwire.CompletedPartFromObject(pl.ObjectAt(i))
		merged = append(merged, up.parts[p.PartNumber()].data...)
	}
	now := time.Now().UTC()
	etag := fmt.Sprintf("%s-%d", md5Hex(merged), pl.Length())
	h.objs[up.bucket][up.key] = memObj{data: merged, etag: etag, modified: now}
	delete(h.uploads, req.UploadId())
	return objectwire.NewCompleteMultipartUploadResponse(objectwire.CompleteMultipartUploadResponseInput{
		Etag:               etag,
		Size:               int64(len(merged)),
		LastModifiedUnix:   now.Unix(),
		LastModifiedUnixNs: now.UnixNano(),
	}), nil
}

func (h *memHandler) AbortMultipartUpload(_, raw []byte) ([]byte, error) {
	req, err := objectwire.WrapAbortMultipartUploadRequest(raw)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	delete(h.uploads, req.UploadId())
	h.mu.Unlock()
	return objectwire.NewAbortMultipartUploadResponse(), nil
}

func (h *memHandler) ListParts(_, _ []byte) ([]byte, error) {
	return objectwire.NewListPartsResponse(objectwire.ListPartsResponseInput{}), nil
}

func startPlainServer(t *testing.T, bucket string) (*memHandler, string) {
	t.Helper()
	h := newMemHandler(bucket)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := transport.ServeCall(ln, objectwire.CallHandlerHanzoS3Object(h))
	t.Cleanup(func() { _ = srv.Close() })
	return h, srv.Addr().String()
}

func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vfs-zap.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"vfs-zap.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestZAPConforms(t *testing.T) {
	storetest.Run(t, func(t *testing.T) backend.Backend {
		_, addr := startPlainServer(t, "disk")
		be, err := New(Config{
			Endpoint: addr,
			Bucket:   "disk",
			Prefix:   "org/vol",
			Insecure: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = be.Close() })
		return be
	})
}

func TestZAPPQTLSDefault(t *testing.T) {
	cert, pool := selfSignedCert(t)
	h := newMemHandler("disk")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", transport.PQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cert},
	}))
	if err != nil {
		t.Fatalf("tls.Listen(PQTLSConfig): %v", err)
	}
	srv := transport.ServeCall(ln, objectwire.CallHandlerHanzoS3Object(h))
	defer srv.Close()

	be, err := New(Config{
		Endpoint:   srv.Addr().String(),
		Bucket:     "disk",
		Prefix:     "pq/vol",
		ServerName: "vfs-zap.test",
		TLSConfig:  &tls.Config{RootCAs: pool},
	})
	if err != nil {
		t.Fatalf("New(PQ TLS): %v", err)
	}
	defer be.Close()

	zb := be.(*zapBackend)
	st := zb.TLSState()
	if st == nil || st.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 state, got %+v", st)
	}
	if err := transport.VerifyPQTLSState(st); err != nil {
		t.Fatalf("VerifyPQTLSState failed: %v", err)
	}

	ctx := context.Background()
	if err := be.Put(ctx, "head", []byte("pq-verified")); err != nil {
		t.Fatalf("Put over PQ TLS: %v", err)
	}
	got, v, err := be.Get(ctx, "head", 64)
	if err != nil || string(got) != "pq-verified" || v == "" {
		t.Fatalf("Get over PQ TLS = (%q, %q, %v)", got, v, err)
	}
}

func TestZAPRaceStress16Writers(t *testing.T) {
	_, addr := startPlainServer(t, "disk")
	be, err := New(Config{
		Endpoint: addr,
		Bucket:   "disk",
		Prefix:   "race/vol",
		Insecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	ctx := context.Background()
	const writers = 16

	// 16 concurrent PutIfAbsent creators: strictly 1 winner.
	var wins, conflicts atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			_, err := be.PutIfAbsent(ctx, "head", []byte(fmt.Sprintf("init-%d", id)))
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, backend.ErrConflict):
				conflicts.Add(1)
			default:
				t.Errorf("PutIfAbsent writer %d: %v", id, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != writers-1 {
		t.Fatalf("PutIfAbsent 16-writer race: wins=%d conflicts=%d, want 1/%d", wins.Load(), conflicts.Load(), writers-1)
	}

	// 20 rounds of 16 concurrent PutIfVersion racers: strictly 1 winner per round.
	for round := range 20 {
		_, curV, err := be.Get(ctx, "head", backend.Unbounded)
		if err != nil {
			t.Fatalf("round %d Get: %v", round, err)
		}
		wins.Store(0)
		conflicts.Store(0)
		goCh := make(chan struct{})
		for i := range writers {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-goCh
				_, err := be.PutIfVersion(ctx, "head", []byte(fmt.Sprintf("r%d-w%d", round, id)), curV)
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, backend.ErrConflict):
					conflicts.Add(1)
				default:
					t.Errorf("round %d writer %d: %v", round, id, err)
				}
			}(i)
		}
		close(goCh)
		wg.Wait()
		if wins.Load() != 1 || conflicts.Load() != writers-1 {
			t.Fatalf("round %d PutIfVersion 16-writer race: wins=%d conflicts=%d, want 1/%d", round, wins.Load(), conflicts.Load(), writers-1)
		}
	}
}

func TestZAPOpenURLAndValidation(t *testing.T) {
	_, addr := startPlainServer(t, "disk")
	be, err := backend.Open(context.Background(), "zap://disk/org/vol?endpoint="+addr+"&insecure=1")
	if err != nil {
		t.Fatalf("backend.Open: %v", err)
	}
	defer be.Close()
	if got := be.String(); got != "zap://disk/org/vol" {
		t.Fatalf("String() = %q, want zap://disk/org/vol", got)
	}
	if err := be.Put(context.Background(), "k", []byte("ok")); err != nil {
		t.Fatal(err)
	}

	if _, err := backend.Open(context.Background(), "zap://ak:SuperSecret@disk/org?endpoint=127.0.0.1:18901&insecure=1"); err == nil || strings.Contains(err.Error(), "SuperSecret") {
		t.Fatalf("expected credential refusal without leaking secret, got %v", err)
	}
	if _, err := backend.Open(context.Background(), "zap://disk/org/../bad?endpoint=127.0.0.1:18901&insecure=1"); err == nil {
		t.Fatal("expected invalid prefix refusal")
	}
	if _, err := backend.Open(context.Background(), "zap://disk/org?insecure=1"); err == nil {
		t.Fatal("expected missing endpoint refusal")
	}
}

func TestZAPLargeConditionalRefused(t *testing.T) {
	h, addr := startPlainServer(t, "disk")
	be, err := New(Config{Endpoint: addr, Bucket: "disk", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	oversize := make([]byte, objectwire.MaxSinglePutBytes+1)
	before := h.requests.Load()
	if _, err := be.PutIfAbsent(context.Background(), "obj", oversize); !errors.Is(err, backend.ErrTooLarge) {
		t.Fatalf("PutIfAbsent oversize = %v, want ErrTooLarge", err)
	}
	if _, err := be.PutIfVersion(context.Background(), "obj", oversize, "v1"); !errors.Is(err, backend.ErrTooLarge) {
		t.Fatalf("PutIfVersion oversize = %v, want ErrTooLarge", err)
	}
	if n := h.requests.Load() - before; n != 0 {
		t.Fatalf("refused conditional write sent %d RPCs, want 0", n)
	}
}
