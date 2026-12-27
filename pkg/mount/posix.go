//go:build linux || darwin

package mount

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"syscall"

	"hanzo.ai/vfs"
)

// What a request does to a Volume, the same whichever front received it: the kernel's
// FUSE mount (fuse_unix.go) or a client on a socket (serve.go).

// owner is the user and group an inode appears to have. An inode with no owner of its
// own belongs to whoever runs the server.
func owner(in vfs.Inode) (uid, gid uint32) {
	if in.Owned {
		return in.UID, in.GID
	}
	return uint32(os.Getuid()), uint32(os.Getgid())
}

// errRemoved says that the name was removed between two steps of a creation.
var errRemoved = errors.New("mount: the name was removed while it was being created")

// create makes the file name in dir and opens it, or opens the one that exists:
// open(O_CREAT) of a file that exists opens it, and only O_EXCL makes that an error. A
// kernel that does not look the name up first, or one whose lookup was interrupted and
// not repeated, asks for the creation anyway. A name that another caller removes while
// this one is looked up or opened is created again; a name that is removed every time is
// not an error of this call (EAGAIN).
func create(ctx context.Context, vol *vfs.Volume, dir vfs.InodeID, name string, mode fs.FileMode, flags uint32, who vfs.Option) (vfs.Inode, *vfs.File, error) {
	for range 8 {
		in, f, err := createOnce(ctx, vol, dir, name, mode, flags, who)
		if !errors.Is(err, errRemoved) {
			return in, f, err
		}
	}
	return vfs.Inode{}, nil, syscall.EAGAIN
}

func createOnce(ctx context.Context, vol *vfs.Volume, dir vfs.InodeID, name string, mode fs.FileMode, flags uint32, who vfs.Option) (vfs.Inode, *vfs.File, error) {
	in, err := vol.Create(ctx, dir, name, mode, who)
	if errors.Is(err, fs.ErrExist) && flags&uint32(os.O_EXCL) == 0 {
		if in, err = vol.Lookup(ctx, dir, name); errors.Is(err, fs.ErrNotExist) {
			return in, nil, errRemoved
		}
		switch {
		case err != nil:
		case in.IsDir():
			err = vfs.ErrIsDir
		case flags&uint32(os.O_TRUNC) != 0:
			err = vol.Truncate(ctx, in.ID, 0)
		}
	}
	if err != nil {
		return in, nil, err
	}
	f, err := vol.Open(ctx, in.ID)
	if errors.Is(err, fs.ErrNotExist) {
		return in, nil, errRemoved
	}
	return in, f, err
}

// The flags of fallocate(2) that the kernel hands a FUSE file system.
const (
	fallocKeepSize  = 0x01
	fallocPunchHole = 0x02
	fallocZeroRange = 0x10
)

// fallocate reserves, deallocates or zeroes a range. A Volume reserves nothing: a range is
// bytes that cost nothing until they are written, so an allocation extends the file as
// fallocate does and keeps no room back. Punching a hole, and zeroing a range, deallocate it.
func fallocate(ctx context.Context, f *vfs.File, off, length uint64, mode uint32) error {
	keep := mode&fallocKeepSize != 0
	punch := mode&fallocPunchHole != 0
	zero := mode&fallocZeroRange != 0
	if mode&^(fallocKeepSize|fallocPunchHole|fallocZeroRange) != 0 || punch && zero || punch && !keep {
		return syscall.EOPNOTSUPP
	}
	if off+length < off || off+length > vfs.MaxSize {
		return syscall.EFBIG
	}
	if punch || zero {
		if err := f.Punch(ctx, off, length); err != nil {
			return err
		}
	}
	if end := off + length; !keep && !punch {
		in, err := f.Stat(ctx)
		if err != nil {
			return err
		}
		if end > in.Size {
			return f.Truncate(ctx, end)
		}
	}
	return nil
}
