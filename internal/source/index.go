// Package source finds files that differ from what git checked out.
package source

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
)

// entry is a file in git's index, which lists what git put in a work tree.
type entry struct {
	path  string
	link  bool   // a symbolic link
	hash  []byte // of the content, SHA-1 or SHA-256
	stamp stamp  // what the file looked like when git wrote it
}

var (
	errIndex = errors.New("git's index can't be read")
	errSplit = errors.New("git's index is split into several files, which isn't supported")
)

const (
	modeType    = 0o170000
	modeFile    = 0o100000
	modeLink    = 0o120000
	extended    = 0x4000 // a flag: more flags follow
	stages      = 0x3000 // not zero while a merge isn't finished
	notCheckout = 0x4000 // an extended flag: git left the file out
)

// parseIndex reads an index. Its format is in gitformat-index(5).
func parseIndex(data []byte) ([]entry, error) {
	if len(data) < 12 || string(data[:4]) != "DIRC" {
		return nil, errIndex
	}
	version := binary.BigEndian.Uint32(data[4:])
	if version < 2 || version > 4 {
		return nil, errIndex
	}
	// The index doesn't say which hash it uses, but only the right one fits.
	for _, size := range []int{20, 32} {
		if list, err := parseEntries(data, version, size); !errors.Is(err, errIndex) {
			return list, err
		}
	}
	return nil, errIndex
}

func parseEntries(data []byte, version uint32, hashSize int) ([]entry, error) {
	if len(data) < 12+hashSize {
		return nil, errIndex
	}
	count, end := binary.BigEndian.Uint32(data[8:]), len(data)-hashSize
	var list []entry
	var path []byte
	at := 12
	for range count {
		start := at
		if at+40+hashSize+2 > end {
			return nil, errIndex
		}
		field := func(i int) uint32 { return binary.BigEndian.Uint32(data[start+4*i:]) }
		mode := field(6)
		e := entry{link: mode&modeType == modeLink, stamp: stamp{
			changed: nanoseconds(field(0), field(1)), modified: nanoseconds(field(2), field(3)), inode: uint64(field(5)), size: int64(field(9)),
		}}
		at += 40
		e.hash = data[at : at+hashSize]
		at += hashSize
		flags, more := binary.BigEndian.Uint16(data[at:]), uint16(0)
		at += 2
		if flags&extended != 0 {
			if version < 3 || at+2 > end {
				return nil, errIndex
			}
			more = binary.BigEndian.Uint16(data[at:])
			at += 2
		}
		if version == 4 {
			// Only what differs from the path before is there.
			drop, n := varint(data[at:end])
			if n == 0 || drop > len(path) {
				return nil, errIndex
			}
			path = slices.Clone(path[:len(path)-drop])
			at += n
		} else {
			path = nil
		}
		n := bytes.IndexByte(data[at:end], 0)
		if n < 0 {
			return nil, errIndex
		}
		path = append(path, data[at:at+n]...)
		at += n + 1
		if version < 4 {
			at = start + (at-start+7)/8*8
			if at > end {
				return nil, errIndex
			}
		}
		if t := mode & modeType; (t == modeFile || t == modeLink) && flags&stages == 0 && more&notCheckout == 0 {
			e.path = string(path)
			list = append(list, e)
		}
	}
	for at < end {
		if at+8 > end {
			return nil, errIndex
		}
		if string(data[at:at+4]) == "link" {
			return nil, errSplit
		}
		at += 8 + int(binary.BigEndian.Uint32(data[at+4:]))
	}
	if at != end {
		return nil, errIndex
	}
	return list, nil
}

// varint reads a number and returns its length, or 0 if there is none.
func varint(b []byte) (value, n int) {
	for i, c := range b[:min(len(b), 4)] {
		if i > 0 {
			value++
		}
		value = value<<7 | int(c&0x7f)
		if c&0x80 == 0 {
			return value, i + 1
		}
	}
	return 0, 0
}

func nanoseconds(seconds, rest uint32) int64 { return int64(seconds)*1e9 + int64(rest) }
