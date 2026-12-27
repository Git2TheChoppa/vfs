// Package zap implements backend.Backend over the native HanzoS3Object ZAP
// RPC service (zero HTTP, zero AWS SDK). Connections default to post-quantum
// TLS 1.3 via zap-proto.io/go/transport.PQTLSConfig; pass insecure=1 (or
// Config.Insecure) for loopback/tests only.
//
// URL syntax:
//
//	zap://bucket/prefix?endpoint=host:18901[&insecure=1][&server_name=sni]
//
// Credentials are never accepted in the URL userinfo. openZAP reads optional
// S3 credentials from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
// AWS_SESSION_TOKEN (falling back to S3_ACCESS_KEY / S3_SECRET_KEY) and sends
// them in rpc.Call.Cap; callers calling New pass them explicitly in Config.
package zap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	objectwire "hanzo.ai/s3/s3/wire/object"
	"zap-proto.io/go/rpc"
	"zap-proto.io/go/transport"

	"hanzo.ai/vfs/pkg/backend"
)

func init() {
	backend.Register("zap", openZAP)
}

const (
	// multipartPartSize splits unconditional writes above MaxSinglePutBytes
	// into parts that each fit comfortably inside transport's 64 MiB frame cap.
	multipartPartSize = 16 << 20
	listPageSize      = 1000
)

// Config names a bucket and prefix on a HanzoS3Object ZAP endpoint.
type Config struct {
	Endpoint     string      // host:port of the HanzoS3Object ZAP service (e.g. host:18901)
	Bucket       string
	Prefix       string      // key prefix inside the bucket (validated with backend.ValidPrefix)
	Insecure     bool        // plaintext TCP for loopback/tests; false enforces PQ TLS 1.3
	TLSConfig    *tls.Config // optional base TLS config hardened with transport.PQTLSConfig
	ServerName   string      // optional TLS SNI override (defaults to host from Endpoint)
	AccessKey    string      // optional S3 access key carried in rpc.Call.Cap
	SecretKey    string      // optional S3 secret key carried in rpc.Call.Cap
	SessionToken string      // optional S3 session token carried in rpc.Call.Cap
	Lanes        int         // optional striped connection count (<=1 uses a single conn)
}

type zapBackend struct {
	conn   transport.Conn
	cap    []byte
	bucket string
	prefix string
	desc   string

	closeOnce sync.Once
	closeErr  error
}

// New dials endpoint and returns a backend.Backend speaking HanzoS3Object over ZAP.
func New(c Config) (backend.Backend, error) {
	if c.Endpoint == "" || c.Bucket == "" {
		return nil, fmt.Errorf("zap backend: endpoint and bucket are required")
	}
	if err := backend.ValidPrefix(c.Prefix); err != nil {
		return nil, fmt.Errorf("zap backend: %w", err)
	}
	conn, err := dial(c)
	if err != nil {
		return nil, fmt.Errorf("zap backend: dial %s: %w", c.Endpoint, err)
	}
	var capBytes []byte
	if c.AccessKey != "" || c.SecretKey != "" || c.SessionToken != "" {
		capBytes = objectwire.NewAuthCapability(objectwire.AuthCapabilityInput{
			AccessKey:    c.AccessKey,
			SecretKey:    c.SecretKey,
			SessionToken: c.SessionToken,
		})
	}
	return &zapBackend{
		conn:   conn,
		cap:    capBytes,
		bucket: c.Bucket,
		prefix: c.Prefix,
		desc:   "zap://" + c.Bucket + "/" + c.Prefix,
	}, nil
}

func dial(c Config) (transport.Conn, error) {
	if c.Insecure {
		if c.Lanes > 1 {
			return transport.DialStriped("tcp", c.Endpoint, c.Lanes)
		}
		return transport.Dial("tcp", c.Endpoint)
	}
	var base *tls.Config
	if c.TLSConfig != nil {
		base = c.TLSConfig.Clone()
	} else {
		base = &tls.Config{}
	}
	if base.ServerName == "" {
		if c.ServerName != "" {
			base.ServerName = c.ServerName
		} else if host, _, err := net.SplitHostPort(c.Endpoint); err == nil && host != "" {
			base.ServerName = host
		}
	}
	pqCfg := transport.PQTLSConfig(base)
	var (
		conn transport.Conn
		err  error
	)
	if c.Lanes > 1 {
		conn, err = transport.DialStripedTLS("tcp", c.Endpoint, pqCfg, c.Lanes)
	} else {
		conn, err = transport.DialTLS("tcp", c.Endpoint, pqCfg)
	}
	if err != nil {
		return nil, err
	}
	if err := transport.VerifyPQTLSState(conn.TLS()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// openZAP serves zap://bucket/prefix?endpoint=host:18901[&insecure=1][&server_name=sni].
func openZAP(_ context.Context, u *url.URL) (backend.Backend, error) {
	if u.User != nil {
		return nil, fmt.Errorf("zap backend: a credential in the URL is refused; use the environment or zap.New")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("zap backend: missing bucket")
	}
	prefix := strings.TrimPrefix(u.Path, "/")
	if err := backend.ValidPrefix(prefix); err != nil {
		return nil, fmt.Errorf("zap backend: %w", err)
	}
	q := u.Query()
	endpoint := q.Get("endpoint")
	if endpoint == "" {
		return nil, fmt.Errorf("zap backend: missing endpoint query parameter")
	}
	insecure := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	sessionToken := os.Getenv("AWS_SESSION_TOKEN")
	if accessKey == "" && secretKey == "" {
		accessKey = os.Getenv("S3_ACCESS_KEY")
		secretKey = os.Getenv("S3_SECRET_KEY")
	}
	return New(Config{
		Endpoint:     endpoint,
		Bucket:       u.Host,
		Prefix:       prefix,
		Insecure:     insecure,
		ServerName:   q.Get("server_name"),
		AccessKey:    accessKey,
		SecretKey:    secretKey,
		SessionToken: sessionToken,
	})
}

func (z *zapBackend) k(key string) string {
	if z.prefix == "" {
		return key
	}
	return z.prefix + "/" + key
}

func (z *zapBackend) call(ctx context.Context, method uint32, name string, payload []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req := rpc.Call{
		Method:    method,
		PromiseID: z.conn.NextPromiseID(),
		Target:    rpc.NoTarget,
		Cap:       z.cap,
		Payload:   payload,
	}
	resp, err := transport.CallDirect(ctx, z.conn, req)
	if err != nil {
		return nil, err
	}
	if resp.Status != rpc.StatusOK {
		return nil, &objectwire.RPCError{Method: name, Status: resp.Status, Body: string(resp.Body)}
	}
	return resp.Body, nil
}

func s3ErrorCode(err error) (code string, status uint32, ok bool) {
	var rpcErr *objectwire.RPCError
	if !errors.As(err, &rpcErr) {
		return "", 0, false
	}
	body := strings.TrimSpace(rpcErr.Body)
	if strings.HasPrefix(body, "[S3:") {
		if end := strings.IndexByte(body, ']'); end > 4 {
			return body[4:end], rpcErr.Status, true
		}
	}
	return "", rpcErr.Status, true
}

func mapNotFound(err error, key string) error {
	if err == nil {
		return nil
	}
	if code, status, ok := s3ErrorCode(err); ok {
		if code == "NoSuchKey" || code == "NoSuchBucket" || code == "NotFound" || status == rpc.StatusNotFound {
			return fmt.Errorf("%w: %s", backend.ErrNotFound, key)
		}
	}
	return err
}

func mapGetError(err error, key string, max int64) error {
	if err == nil {
		return nil
	}
	if code, status, ok := s3ErrorCode(err); ok {
		switch {
		case code == "EntityTooLarge" || status == 413:
			return fmt.Errorf("%w: %s is larger than %d bytes", backend.ErrTooLarge, key, max)
		case code == "NoSuchKey" || code == "NoSuchBucket" || code == "NotFound" || status == rpc.StatusNotFound:
			return fmt.Errorf("%w: %s", backend.ErrNotFound, key)
		}
	}
	return err
}

func mapConditionalError(err error, key string, dataLen int, missingIsConflict bool) error {
	if err == nil {
		return nil
	}
	if code, status, ok := s3ErrorCode(err); ok {
		switch {
		case code == "EntityTooLarge" || status == 413:
			return fmt.Errorf("%w: conditional write of %d bytes to %s exceeds single-request limit", backend.ErrTooLarge, dataLen, key)
		case code == "PreconditionFailed" || code == "ConditionalRequestConflict" || status == 412 || status == 409:
			return fmt.Errorf("%w: %s", backend.ErrConflict, key)
		case missingIsConflict && (code == "NoSuchKey" || status == rpc.StatusNotFound):
			return fmt.Errorf("%w: %s is absent", backend.ErrConflict, key)
		}
	}
	return err
}

func (z *zapBackend) Get(ctx context.Context, key string, max int64) ([]byte, backend.Version, error) {
	if max < 0 {
		return nil, "", fmt.Errorf("zap backend: negative max_bytes %d", max)
	}
	req := objectwire.NewGetObjectRequest(objectwire.GetObjectRequestInput{
		Bucket:      z.bucket,
		Key:         z.k(key),
		HasMaxBytes: max != backend.Unbounded,
		MaxBytes:    max,
	})
	body, err := z.call(ctx, objectwire.HanzoS3ObjectGetObjectOrdinal, "GetObject", req)
	if err != nil {
		return nil, "", mapGetError(err, key, max)
	}
	resp, err := objectwire.WrapGetObjectResponse(body)
	if err != nil {
		return nil, "", err
	}
	if resp.Size() > max || int64(len(resp.Data())) > max {
		return nil, "", fmt.Errorf("%w: %s is larger than %d bytes", backend.ErrTooLarge, key, max)
	}
	data := resp.Data()
	out := make([]byte, len(data))
	copy(out, data)
	return out, backend.Version(strings.Clone(resp.Etag())), nil
}

func (z *zapBackend) GetRange(ctx context.Context, key string, off, n int64) ([]byte, error) {
	if off < 0 || n < 0 {
		return nil, fmt.Errorf("zap backend: invalid range %d+%d for %s", off, n, key)
	}
	if n == 0 {
		size, err := z.Stat(ctx, key)
		if err != nil {
			return nil, err
		}
		if off > size {
			return nil, fmt.Errorf("zap backend: range %d+0 past end of %s (%d bytes)", off, key, size)
		}
		return []byte{}, nil
	}
	if off > math.MaxInt64-n {
		return nil, fmt.Errorf("zap backend: range %d+%d overflows for %s", off, n, key)
	}
	req := objectwire.NewGetObjectRequest(objectwire.GetObjectRequestInput{
		Bucket:     z.bucket,
		Key:        z.k(key),
		HasRange:   true,
		RangeStart: off,
		RangeEnd:   off + n - 1,
		ExactRange: true,
	})
	body, err := z.call(ctx, objectwire.HanzoS3ObjectGetObjectOrdinal, "GetObject", req)
	if err != nil {
		return nil, mapNotFound(err, key)
	}
	resp, err := objectwire.WrapGetObjectResponse(body)
	if err != nil {
		return nil, err
	}
	data := resp.Data()
	if int64(len(data)) != n {
		return nil, fmt.Errorf("zap backend: range %d+%d of %s returned %d bytes", off, n, key, len(data))
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

func (z *zapBackend) Put(ctx context.Context, key string, data []byte) error {
	if int64(len(data)) <= objectwire.MaxSinglePutBytes {
		req := objectwire.NewPutObjectRequest(objectwire.PutObjectRequestInput{
			Bucket:      z.bucket,
			Key:         z.k(key),
			Data:        data,
			ContentType: "application/octet-stream",
		})
		_, err := z.call(ctx, objectwire.HanzoS3ObjectPutObjectOrdinal, "PutObject", req)
		return err
	}
	return z.putMultipart(ctx, key, data)
}

func (z *zapBackend) putMultipart(ctx context.Context, key string, data []byte) error {
	fullKey := z.k(key)
	createReq := objectwire.NewCreateMultipartUploadRequest(objectwire.CreateMultipartUploadRequestInput{
		Bucket:      z.bucket,
		Key:         fullKey,
		ContentType: "application/octet-stream",
	})
	createBody, err := z.call(ctx, objectwire.HanzoS3ObjectCreateMultipartUploadOrdinal, "CreateMultipartUpload", createReq)
	if err != nil {
		return err
	}
	createResp, err := objectwire.WrapCreateMultipartUploadResponse(createBody)
	if err != nil {
		return err
	}
	uploadID := strings.Clone(createResp.UploadId())
	abort := func() {
		abortReq := objectwire.NewAbortMultipartUploadRequest(objectwire.AbortMultipartUploadRequestInput{
			Bucket:   z.bucket,
			Key:      fullKey,
			UploadId: uploadID,
		})
		_, _ = z.call(context.Background(), objectwire.HanzoS3ObjectAbortMultipartUploadOrdinal, "AbortMultipartUpload", abortReq)
	}

	var parts []objectwire.CompletedPartInput
	var partNo uint32 = 1
	for off := 0; off < len(data); off += multipartPartSize {
		end := off + multipartPartSize
		if end > len(data) {
			end = len(data)
		}
		upReq := objectwire.NewUploadPartRequest(objectwire.UploadPartRequestInput{
			Bucket:     z.bucket,
			Key:        fullKey,
			UploadId:   uploadID,
			PartNumber: partNo,
			Data:       data[off:end],
		})
		upBody, err := z.call(ctx, objectwire.HanzoS3ObjectUploadPartOrdinal, "UploadPart", upReq)
		if err != nil {
			abort()
			return err
		}
		upResp, err := objectwire.WrapUploadPartResponse(upBody)
		if err != nil {
			abort()
			return err
		}
		parts = append(parts, objectwire.CompletedPartInput{
			PartNumber: partNo,
			Etag:       strings.Clone(upResp.Etag()),
		})
		partNo++
	}

	doneReq := objectwire.NewCompleteMultipartUploadRequest(objectwire.CompleteMultipartUploadRequestInput{
		Bucket:   z.bucket,
		Key:      fullKey,
		UploadId: uploadID,
		Parts:    parts,
	})
	if _, err := z.call(ctx, objectwire.HanzoS3ObjectCompleteMultipartUploadOrdinal, "CompleteMultipartUpload", doneReq); err != nil {
		abort()
		return err
	}
	return nil
}

func tooLarge(key string, n int) error {
	return fmt.Errorf("%w: a conditional write of %d bytes to %s exceeds the %d bytes one ZAP frame carries", backend.ErrTooLarge, n, key, objectwire.MaxSinglePutBytes)
}

func (z *zapBackend) PutIfAbsent(ctx context.Context, key string, data []byte) (backend.Version, error) {
	if int64(len(data)) > objectwire.MaxSinglePutBytes {
		return "", tooLarge(key, len(data))
	}
	req := objectwire.NewPutObjectRequest(objectwire.PutObjectRequestInput{
		Bucket:      z.bucket,
		Key:         z.k(key),
		Data:        data,
		ContentType: "application/octet-stream",
		IfNoneMatch: "*",
	})
	body, err := z.call(ctx, objectwire.HanzoS3ObjectPutObjectOrdinal, "PutObject", req)
	if err != nil {
		return "", mapConditionalError(err, key, len(data), false)
	}
	resp, err := objectwire.WrapPutObjectResponse(body)
	if err != nil {
		return "", err
	}
	return backend.Version(strings.Clone(resp.Etag())), nil
}

func (z *zapBackend) PutIfVersion(ctx context.Context, key string, data []byte, v backend.Version) (backend.Version, error) {
	if int64(len(data)) > objectwire.MaxSinglePutBytes {
		return "", tooLarge(key, len(data))
	}
	req := objectwire.NewPutObjectRequest(objectwire.PutObjectRequestInput{
		Bucket:      z.bucket,
		Key:         z.k(key),
		Data:        data,
		ContentType: "application/octet-stream",
		IfMatch:     string(v),
	})
	body, err := z.call(ctx, objectwire.HanzoS3ObjectPutObjectOrdinal, "PutObject", req)
	if err != nil {
		return "", mapConditionalError(err, key, len(data), true)
	}
	resp, err := objectwire.WrapPutObjectResponse(body)
	if err != nil {
		return "", err
	}
	return backend.Version(strings.Clone(resp.Etag())), nil
}

func (z *zapBackend) Delete(ctx context.Context, key string) error {
	req := objectwire.NewDeleteObjectRequest(objectwire.DeleteObjectRequestInput{
		Bucket: z.bucket,
		Key:    z.k(key),
	})
	_, err := z.call(ctx, objectwire.HanzoS3ObjectDeleteObjectOrdinal, "DeleteObject", req)
	if err != nil {
		if errors.Is(mapNotFound(err, key), backend.ErrNotFound) {
			if code, _, ok := s3ErrorCode(err); ok && code == "NoSuchKey" {
				return nil
			}
		}
		return err
	}
	return nil
}

func (z *zapBackend) List(ctx context.Context, prefix string) (<-chan backend.Object, <-chan error) {
	objs := make(chan backend.Object, 256)
	errCh := make(chan error, 1)
	go func() {
		defer close(objs)
		defer close(errCh)
		fullPrefix := z.k(prefix)
		strip := ""
		if z.prefix != "" {
			strip = z.prefix + "/"
		}
		marker := ""
		for {
			if err := ctx.Err(); err != nil {
				errCh <- err
				return
			}
			req := objectwire.NewListObjectsRequest(objectwire.ListObjectsRequestInput{
				Bucket:  z.bucket,
				Prefix:  fullPrefix,
				Marker:  marker,
				MaxKeys: listPageSize,
			})
			body, err := z.call(ctx, objectwire.HanzoS3ObjectListObjectsOrdinal, "ListObjects", req)
			if err != nil {
				errCh <- err
				return
			}
			resp, err := objectwire.WrapListObjectsResponse(body)
			if err != nil {
				errCh <- err
				return
			}
			ol := resp.Objects()
			for i := 0; i < ol.Length(); i++ {
				o := objectwire.ObjectInfoFromObject(ol.ObjectAt(i))
				k := strings.Clone(o.Key())
				if strip != "" {
					k = strings.TrimPrefix(k, strip)
				}
				var mod time.Time
				if ns := o.LastModifiedUnixNs(); ns > 0 {
					mod = time.Unix(0, ns).UTC()
				} else if sec := o.LastModifiedUnix(); sec > 0 {
					mod = time.Unix(sec, 0).UTC()
				}
				select {
				case <-ctx.Done():
					errCh <- ctx.Err()
					return
				case objs <- backend.Object{Key: k, Size: o.Size(), Modified: mod}:
				}
			}
			if !resp.IsTruncated() {
				return
			}
			next := strings.Clone(resp.NextMarker())
			if next == "" || next <= marker {
				return
			}
			marker = next
		}
	}()
	return objs, errCh
}

func (z *zapBackend) Stat(ctx context.Context, key string) (int64, error) {
	req := objectwire.NewStatObjectRequest(objectwire.StatObjectRequestInput{
		Bucket: z.bucket,
		Key:    z.k(key),
	})
	body, err := z.call(ctx, objectwire.HanzoS3ObjectStatObjectOrdinal, "StatObject", req)
	if err != nil {
		return 0, mapNotFound(err, key)
	}
	resp, err := objectwire.WrapStatObjectResponse(body)
	if err != nil {
		return 0, err
	}
	return resp.Size(), nil
}

func (z *zapBackend) Close() error {
	z.closeOnce.Do(func() {
		if z.conn != nil {
			z.closeErr = z.conn.Close()
		}
	})
	return z.closeErr
}

func (z *zapBackend) String() string { return z.desc }

// TLSState returns the underlying TLS connection state, or nil on plaintext.
func (z *zapBackend) TLSState() *tls.ConnectionState {
	if z.conn == nil {
		return nil
	}
	return z.conn.TLS()
}

var _ backend.Backend = (*zapBackend)(nil)
