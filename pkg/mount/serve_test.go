//go:build linux || darwin

package mount

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"lux.network/age"

	"hanzo.ai/vfs"
	"hanzo.ai/vfs/pkg/backend"
	_ "hanzo.ai/vfs/pkg/backend/file"
)

// volume makes a Volume on a file:// store and attaches it at Round 1, or opens it
// read-only at round 0. It returns the Config to open the store again with.
func volume(t *testing.T, round uint64) (*vfs.Volume, vfs.Config) {
	t.Helper()
	ctx := context.Background()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	be, err := backend.Open(ctx, "file://"+t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { be.Close() })
	cfg := vfs.Config{Backend: be, Cipher: vfs.Hybrid(key), Journal: t.TempDir(), JournalCapacity: 64 << 20}
	if err := vfs.Create(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	var v *vfs.Volume
	if round == 0 {
		v, err = vfs.Open(ctx, cfg)
	} else {
		cfg.Round = round
		v, err = vfs.Attach(ctx, cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v, cfg
}

// peer is a FUSE client on the socket: what a VM's virtio-fs device sends.
type peer struct {
	t      *testing.T
	c      net.Conn
	unique uint64
}

// serve starts Serve on a socket in a temporary directory and connects to it. Stop ends
// the server and returns what Serve returned.
func serve(t *testing.T, v *vfs.Volume) (p *peer, stop func() error) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "v.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, v, sock) }()
	var c net.Conn
	var err error
	for range 200 {
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, %v", fi.Mode(), err)
	}
	p = &peer{t: t, c: c}
	return p, func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("Serve did not end")
			return nil
		}
	}
}

// send writes a request without waiting for an answer.
func (p *peer) send(op uint32, node uint64, uid uint32, parts ...[]byte) uint64 {
	p.t.Helper()
	p.unique++
	var body []byte
	for _, b := range parts {
		body = append(body, b...)
	}
	m := make([]byte, inHeaderLen, inHeaderLen+len(body))
	ne.PutUint32(m[0:], uint32(inHeaderLen+len(body)))
	ne.PutUint32(m[4:], op)
	ne.PutUint64(m[8:], p.unique)
	ne.PutUint64(m[16:], node)
	ne.PutUint32(m[24:], uid)
	ne.PutUint32(m[28:], uid)
	m = append(m, body...)
	if _, err := p.c.Write(m); err != nil {
		p.t.Fatal(err)
	}
	return p.unique
}

// call sends a request as uid 1000 and returns the errno and body of its answer.
func (p *peer) call(op uint32, node uint64, parts ...[]byte) (syscall.Errno, []byte) {
	p.t.Helper()
	return p.callAs(1000, op, node, parts...)
}

func (p *peer) callAs(uid, op uint32, node uint64, parts ...[]byte) (syscall.Errno, []byte) {
	p.t.Helper()
	u := p.send(op, node, uid, parts...)
	var h [outHeaderLen]byte
	if _, err := io.ReadFull(p.c, h[:]); err != nil {
		p.t.Fatal(err)
	}
	body := make([]byte, ne.Uint32(h[0:])-outHeaderLen)
	if _, err := io.ReadFull(p.c, body); err != nil {
		p.t.Fatal(err)
	}
	if got := ne.Uint64(h[8:]); got != u {
		p.t.Fatalf("answer to %d, want %d", got, u)
	}
	return syscall.Errno(-int32(ne.Uint32(h[4:]))), body
}

// ok is call that must succeed.
func (p *peer) ok(op uint32, node uint64, parts ...[]byte) []byte {
	p.t.Helper()
	e, body := p.call(op, node, parts...)
	if e != 0 {
		p.t.Fatalf("op %d on %d: %v", op, node, e)
	}
	return body
}

func u32s(vs ...uint32) []byte {
	var b []byte
	for _, v := range vs {
		b = ne.AppendUint32(b, v)
	}
	return b
}

func u64s(vs ...uint64) []byte {
	var b []byte
	for _, v := range vs {
		b = ne.AppendUint64(b, v)
	}
	return b
}

func cstr(ss ...string) []byte {
	var b []byte
	for _, s := range ss {
		b = append(append(b, s...), 0)
	}
	return b
}

// fuseAttr is what a test reads of fuse_attr.
type fuseAttr struct {
	ino, size        uint64
	mode, nlink, uid uint32
}

func readAttr(b []byte) fuseAttr {
	return fuseAttr{ino: ne.Uint64(b[0:]), size: ne.Uint64(b[8:]), mode: ne.Uint32(b[60:]), nlink: ne.Uint32(b[64:]), uid: ne.Uint32(b[68:])}
}

func (p *peer) init() {
	p.t.Helper()
	out := p.ok(opInit, 0, u32s(7, 38, 128<<10, 0xffffffff))
	if len(out) != 64 || ne.Uint32(out[0:]) != 7 || ne.Uint32(out[4:]) != protoMinor {
		p.t.Fatalf("init: %x", out)
	}
	if ne.Uint32(out[12:])&^initWant != 0 || ne.Uint32(out[20:]) != maxWrite || ne.Uint16(out[28:]) != maxPages {
		p.t.Fatalf("init flags %#x max_write %d max_pages %d", ne.Uint32(out[12:]), ne.Uint32(out[20:]), ne.Uint16(out[28:]))
	}
}

func (p *peer) lookup(dir uint64, name string) (syscall.Errno, fuseAttr) {
	p.t.Helper()
	e, out := p.call(opLookup, dir, cstr(name))
	if e != 0 {
		return e, fuseAttr{}
	}
	if len(out) != 128 {
		p.t.Fatalf("entry of %d bytes", len(out))
	}
	return 0, readAttr(out[40:])
}

// names reads a directory through OPENDIR, READDIR (in small pieces) and RELEASEDIR.
func (p *peer) names(dir uint64) []string {
	p.t.Helper()
	fh := ne.Uint64(p.ok(opOpendir, dir, u32s(0, 0)))
	var names []string
	var off uint64
	for {
		out := p.ok(opReaddir, dir, u64s(fh, off), u32s(64, 0), u64s(0), u32s(0, 0))
		if len(out) == 0 {
			break
		}
		for len(out) > 0 {
			off = ne.Uint64(out[8:])
			n := ne.Uint32(out[16:])
			names = append(names, string(out[24:24+n]))
			out = out[(24+int(n)+7)&^7:]
		}
	}
	p.ok(opReleasedir, dir, u64s(fh), u32s(0, 0), u64s(0))
	return names
}

// TestServe drives each operation a guest uses through the socket, and checks that the
// store has the files once the guest syncs.
func TestServe(t *testing.T) {
	v, cfg := volume(t, 1)
	p, stop := serve(t, v)
	p.init()

	if e, _ := p.lookup(1, "none"); e != syscall.ENOENT {
		t.Fatalf("lookup of absent: %v", e)
	}
	// mkdir, then create in it as another user.
	d := ne.Uint64(p.ok(opMkdir, 1, u32s(0o755, 0o022), cstr("d")))
	e, out := p.callAs(1234, opCreate, d, u32s(uint32(os.O_RDWR|os.O_CREATE), syscall.S_IFREG|0o640, 0o022, 0), cstr("f"))
	if e != 0 || len(out) != 128+16 {
		t.Fatalf("create: %v, %d bytes", e, len(out))
	}
	f := readAttr(out[40:])
	if f.mode != syscall.S_IFREG|0o640 || f.uid != 1234 || f.size != 0 {
		t.Fatalf("created %+v", f)
	}
	fh := ne.Uint64(out[128:])

	// write 3 MiB in pieces of max_write, read it back.
	data := bytes.Repeat([]byte("0123456789abcdef"), 3<<16)
	for off := 0; off < len(data); off += maxWrite {
		chunk := data[off:min(off+maxWrite, len(data))]
		w := p.ok(opWrite, f.ino, u64s(fh, uint64(off)), u32s(uint32(len(chunk)), 0), u64s(0), u32s(0, 0), chunk)
		if ne.Uint32(w) != uint32(len(chunk)) {
			t.Fatalf("wrote %d of %d", ne.Uint32(w), len(chunk))
		}
	}
	var got []byte
	for off := 0; ; off += 128 << 10 {
		r := p.ok(opRead, f.ino, u64s(fh, uint64(off)), u32s(128<<10, 0), u64s(0), u32s(0, 0))
		if len(r) == 0 {
			break
		}
		got = append(got, r...)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes of %d", len(got), len(data))
	}
	if a := readAttr(p.ok(opGetattr, f.ino, u32s(0, 0), u64s(0))[16:]); a.size != uint64(len(data)) || a.nlink != 1 {
		t.Fatalf("getattr %+v", a)
	}
	p.ok(opFsync, f.ino, u64s(fh), u32s(0, 0))
	p.ok(opFlush, f.ino, u64s(fh), u32s(0, 0), u64s(0))
	p.ok(opRelease, f.ino, u64s(fh), u32s(0, 0), u64s(0))

	if got := p.names(d); len(got) != 3 || got[0] != "." || got[1] != ".." || got[2] != "f" {
		t.Fatalf("readdir: %q", got)
	}
	// A FORGET is not answered: the next answer is the next request's.
	p.send(opForget, f.ino, 0, u64s(1))
	p.ok(opRename, d, u64s(1), cstr("f", "g"))
	if e, _ := p.lookup(d, "f"); e != syscall.ENOENT {
		t.Fatalf("old name after rename: %v", e)
	}
	if e, a := p.lookup(1, "g"); e != 0 || a.ino != f.ino {
		t.Fatalf("new name after rename: %v %+v", e, a)
	}
	if e, _ := p.call(opRmdir, 1, cstr("none")); e != syscall.ENOENT {
		t.Fatalf("rmdir of absent: %v", e)
	}
	p.ok(opRmdir, 1, cstr("d"))
	// truncate through setattr.
	set := make([]byte, 88)
	ne.PutUint32(set[0:], fattrSize)
	ne.PutUint64(set[16:], 100)
	if a := readAttr(p.ok(opSetattr, f.ino, set)[16:]); a.size != 100 {
		t.Fatalf("setattr size: %+v", a)
	}
	if e, _ := p.call(22 /* GETXATTR */, f.ino, u32s(0, 0), cstr("user.x")); e != syscall.ENOSYS {
		t.Fatalf("getxattr: %v", e)
	}

	// syncfs publishes: a reader of the store sees the file.
	p.ok(opSyncfs, 1, u64s(0))
	cfg.Round = 0
	r, err := vfs.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	in, err := r.Resolve(context.Background(), "/g")
	if err != nil || in.Size != 100 {
		t.Fatalf("store has /g: %+v %v", in, err)
	}
	r.Close()

	p.ok(opUnlink, 1, cstr("g"))
	if e, _ := p.lookup(1, "g"); e != syscall.ENOENT {
		t.Fatalf("lookup after unlink: %v", e)
	}
	p.ok(opDestroy, 0)
	p.c.Close()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// TestServeReadOnly: a Volume opened to read refuses every change, EROFS.
func TestServeReadOnly(t *testing.T) {
	w, cfg := volume(t, 1)
	in, err := w.Create(context.Background(), vfs.RootInode, "f", 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg.Round = 0
	v, err := vfs.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	p, stop := serve(t, v)
	defer stop()
	p.init()
	if e, _ := p.call(opMkdir, 1, u32s(0o755, 0), cstr("d")); e != syscall.EROFS {
		t.Fatalf("mkdir: %v", e)
	}
	if e, _ := p.call(opCreate, 1, u32s(uint32(os.O_RDWR|os.O_CREATE), syscall.S_IFREG|0o644, 0, 0), cstr("g")); e != syscall.EROFS {
		t.Fatalf("create: %v", e)
	}
	if e, _ := p.call(opOpen, uint64(in.ID), u32s(uint32(os.O_WRONLY), 0)); e != syscall.EROFS {
		t.Fatalf("open O_WRONLY: %v", e)
	}
	fh := ne.Uint64(p.ok(opOpen, uint64(in.ID), u32s(uint32(os.O_RDONLY), 0)))
	p.ok(opRelease, uint64(in.ID), u64s(fh), u32s(0, 0), u64s(0))
	p.ok(opSyncfs, 1, u64s(0))
}

// TestServeRefuses: an INIT of another major version, and a frame that is not a request.
func TestServeRefuses(t *testing.T) {
	v, _ := volume(t, 1)
	p, stop := serve(t, v)
	defer stop()
	if e, _ := p.call(opInit, 0, u32s(6, 0, 0, 0)); e != syscall.EPROTO {
		t.Fatalf("init 6.0: %v", e)
	}
	if e, _ := p.call(opRead, 1, u64s(99, 0), u32s(10, 0), u64s(0), u32s(0, 0)); e != syscall.EBADF {
		t.Fatalf("read of an unknown handle: %v", e)
	}
	// A length below a header's ends the connection.
	if _, err := p.c.Write(u32s(8, 0)); err != nil {
		t.Fatal(err)
	}
	p.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := p.c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after a bad frame: %v, want EOF", err)
	}
}

func TestModes(t *testing.T) {
	for _, u := range []uint32{
		syscall.S_IFREG | 0o644, syscall.S_IFDIR | 0o755 | syscall.S_ISVTX, syscall.S_IFLNK | 0o777,
		syscall.S_IFIFO | 0o600, syscall.S_IFSOCK | 0o600, syscall.S_IFCHR | 0o600, syscall.S_IFBLK | 0o600,
		syscall.S_IFREG | 0o755 | syscall.S_ISUID | syscall.S_ISGID,
	} {
		if got := unixMode(fileMode(u)); got != u {
			t.Errorf("%o: round trip %o", u, got)
		}
	}
}
