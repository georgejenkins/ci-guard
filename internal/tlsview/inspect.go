package tlsview

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// point is a place in a program or library that a probe is attached to.
type point struct {
	probe  string // the program in probe.c
	offset uint64 // in the file
	result uint64 // how the function reports what it wrote
	ret    bool   // when the function returns
}

// How a function in a C library reports what it wrote, as in probe.c.
const (
	returnsInt  = 1
	returnsSize = 2
	writesSize  = 3
)

// writers are the functions of C libraries that send data, and closers those
// that end a connection. The first argument of each is the connection.
var (
	writers = map[string]uint64{
		"SSL_write":           returnsInt,
		"SSL_write_ex":        writesSize,
		"gnutls_record_send":  returnsSize,
		"gnutls_record_send2": returnsSize,
	}
	closers = []string{"SSL_free", "gnutls_deinit"}
)

// Go's own library.
const (
	goWrite = "crypto/tls.(*Conn).Write"
	goClose = "crypto/tls.(*Conn).Close"
)

// maxTable is the largest part of a file that is read, in bytes.
const maxTable = 256 << 20

// inspect finds where a program or library sends data over TLS. It returns
// nothing if it has no TLS library that is known.
func inspect(f io.ReaderAt) (points []point, err error) {
	defer func() {
		// The file can be anything that a step wrote.
		if r := recover(); r != nil {
			points, err = nil, fmt.Errorf("reading the program: %v", r)
		}
	}()
	e, err := elf.NewFile(f)
	if err != nil {
		return nil, err
	}
	if e.Class != elf.ELFCLASS64 || e.Machine != elf.EM_X86_64 {
		return nil, errors.New("not a program for this processor")
	}
	names := slices.Clone(closers)
	for n := range writers {
		names = append(names, n)
	}
	found, err := symbols(e, append(names, goWrite, goClose, "runtime.text"))
	if err != nil {
		return nil, err
	}
	add := func(p point, address uint64) {
		if off, ok := fileOffset(e, address); ok {
			p.offset = off
			points = append(points, p)
		}
	}
	for name, kind := range writers {
		if a := found[name]; a != 0 {
			add(point{probe: "on_enter", result: kind}, a)
			add(point{probe: "on_leave", result: kind, ret: true}, a)
		}
	}
	for _, name := range closers {
		if a := found[name]; a != 0 && len(points) > 0 {
			add(point{probe: "on_close"}, a)
		}
	}
	write, end, err := goFunctions(e, found)
	if write != 0 {
		add(point{probe: "on_go_write"}, write)
	}
	if end != 0 {
		add(point{probe: "on_go_close"}, end)
	}
	return points, err
}

func fileOffset(e *elf.File, address uint64) (uint64, bool) {
	for _, p := range e.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && address >= p.Vaddr && address-p.Vaddr < p.Filesz {
			return address - p.Vaddr + p.Off, true
		}
	}
	return 0, false
}

func contents(s *elf.Section) ([]byte, error) {
	if s.Type == elf.SHT_NOBITS || s.Size > maxTable || s.Flags&elf.SHF_COMPRESSED != 0 {
		return nil, fmt.Errorf("the section %s can't be read", s.Name)
	}
	b := make([]byte, s.Size)
	_, err := io.ReadFull(s.Open(), b)
	return b, err
}

// symbols finds the addresses of functions by name. It looks for the names
// first, because few programs have any of them and some have many symbols.
func symbols(e *elf.File, names []string) (map[string]uint64, error) {
	found := make(map[string]uint64)
	var tables []*elf.Section
	for _, kind := range []elf.SectionType{elf.SHT_DYNSYM, elf.SHT_SYMTAB} {
		for _, s := range e.Sections {
			if s.Type == kind && int(s.Link) < len(e.Sections) {
				tables = append(tables, s)
			}
		}
	}
	for _, s := range tables {
		// The second list is longer, and has the exported functions as well.
		if found["SSL_write"] != 0 || found["gnutls_record_send"] != 0 {
			break
		}
		strings, err := contents(e.Sections[s.Link])
		if err != nil {
			return nil, err
		}
		at := make(map[uint32]string)
		for _, n := range names {
			for _, i := range positions(strings, n) {
				at[i] = n
			}
		}
		if len(at) == 0 {
			continue
		}
		table, err := contents(s)
		if err != nil {
			return nil, err
		}
		for ; len(table) >= elf.Sym64Size; table = table[elf.Sym64Size:] {
			name, ok := at[binary.LittleEndian.Uint32(table)]
			section, value := binary.LittleEndian.Uint16(table[6:]), binary.LittleEndian.Uint64(table[8:])
			if ok && section != uint16(elf.SHN_UNDEF) && found[name] == 0 {
				found[name] = value
			}
		}
	}
	return found, nil
}

// positions returns where a list of strings, each with a zero byte at its end,
// has one or ends with it.
func positions(list []byte, s string) []uint32 {
	var out []uint32
	want := append([]byte(s), 0)
	for from := 0; ; {
		i := bytes.Index(list[from:], want)
		if i < 0 {
			return out
		}
		out = append(out, uint32(from+i))
		from += i + len(want)
	}
}

// goFunctions returns the addresses in a Go program at which its TLS
// connections write and close.
func goFunctions(e *elf.File, found map[string]uint64) (write, end uint64, err error) {
	var pcln *elf.Section
	for _, name := range []string{".gopclntab", ".data.rel.ro.gopclntab"} {
		if s := e.Section(name); s != nil {
			pcln = s
		}
	}
	text := e.Section(".text")
	if pcln == nil || text == nil {
		return 0, 0, nil
	}
	write, end = found[goWrite], found[goClose]
	if write == 0 {
		data, err := contents(pcln)
		if err != nil {
			return 0, 0, err
		}
		if positions(data, goWrite) == nil {
			return 0, 0, nil
		}
		t, err := newFuncTable(data)
		if err != nil {
			return 0, 0, err
		}
		entries := t.find(goWrite, goClose)
		if entries[goWrite] == 0 {
			return 0, 0, nil
		}
		start, err := t.textStart(text, found["runtime.text"], entries[goWrite])
		if err != nil {
			return 0, 0, err
		}
		write = start + uint64(entries[goWrite])
		if entries[goClose] != 0 {
			end = start + uint64(entries[goClose])
		}
	}
	// A function begins with a check whether its stack is large enough. If it
	// isn't, it starts again after the stack has grown. The probe has to be
	// after that, or it would count the data twice.
	n := stackCheck(at(text, write))
	if n == 0 {
		return 0, 0, errors.New("it is built with a version of Go that isn't known")
	}
	return write + uint64(n), end, nil
}

// at returns the start of a function's code.
func at(text *elf.Section, address uint64) []byte {
	b := make([]byte, 32)
	if address < text.Addr || address-text.Addr >= text.Size {
		return nil
	}
	n, _ := text.ReadAt(b, int64(address-text.Addr))
	return b[:n]
}

// stackCheck returns the length of the check at the start of a Go function, or
// 0 if there is none. Since Go 1.17, that is a comparison with a field of the
// goroutine, which R14 leads to, and a jump.
func stackCheck(code []byte) int {
	n := 0
	switch {
	case bytes.HasPrefix(code, []byte{0x49, 0x3b, 0x66, 0x10}): // cmp rsp, [r14+16]
		n = 4
	case bytes.HasPrefix(code, []byte{0x4c, 0x8d, 0x64, 0x24}): // lea r12, [rsp-x]
		n = 5
	case bytes.HasPrefix(code, []byte{0x4c, 0x8d, 0xa4, 0x24}): // the same with a larger x
		n = 8
	}
	if n == 0 || len(code) < n+10 {
		return 0
	}
	if n > 4 {
		if !bytes.HasPrefix(code[n:], []byte{0x4d, 0x3b, 0x66, 0x10}) { // cmp r12, [r14+16]
			return 0
		}
		n += 4
	}
	switch {
	case code[n] == 0x76: // jbe
		return n + 2
	case code[n] == 0x0f && code[n+1] == 0x86:
		return n + 6
	}
	return 0
}

// funcTable is Go's own list of the functions in a program, which it has even
// without symbols.
type funcTable struct {
	names []byte
	funcs []byte // one entry for each function, and then their descriptions
	count int
}

// newFuncTable reads the list. Its format is that of runtime.pcHeader.
func newFuncTable(data []byte) (*funcTable, error) {
	if len(data) < 72 || data[7] != 8 {
		return nil, errors.New("its list of functions can't be read")
	}
	// The formats of Go 1.18 and 1.20.
	if m := binary.LittleEndian.Uint32(data); m != 0xfffffff0 && m != 0xfffffff1 {
		return nil, errors.New("it is built with a version of Go that isn't known")
	}
	field := func(i int) uint64 { return binary.LittleEndian.Uint64(data[8+8*i:]) }
	count, names, files, funcs := field(0), field(3), field(4), field(7)
	size := uint64(len(data))
	if names > files || files > size || funcs > size || count > (size-funcs)/8 {
		return nil, errors.New("its list of functions is damaged")
	}
	return &funcTable{names: data[names:files], funcs: data[funcs:], count: int(count)}, nil
}

// entry returns where a function begins, counted from the start of Go's code,
// and the position of its name.
func (t *funcTable) entry(i int) (start, name uint32) {
	start, description := binary.LittleEndian.Uint32(t.funcs[8*i:]), binary.LittleEndian.Uint32(t.funcs[8*i+4:])
	if uint64(description)+8 > uint64(len(t.funcs)) {
		return start, 0
	}
	return start, binary.LittleEndian.Uint32(t.funcs[description+4:])
}

func (t *funcTable) find(names ...string) map[string]uint32 {
	at := make(map[uint32]string)
	for _, n := range names {
		for _, i := range positions(t.names, n) {
			at[i] = n
		}
	}
	out := make(map[string]uint32)
	for i := range t.count {
		start, name := t.entry(i)
		if n, ok := at[name]; ok {
			out[n] = start
		}
	}
	return out
}

// textStart returns the address that the entries count from. A linker for C can
// put other code before Go's.
func (t *funcTable) textStart(text *elf.Section, symbol uint64, known uint32) (uint64, error) {
	if symbol != 0 {
		return symbol, nil
	}
	if text.Size > maxTable {
		return 0, errors.New("it is too large")
	}
	code, err := contents(text)
	if err != nil {
		return 0, err
	}
	// Most functions begin with the check of the stack.
	var sample []uint32
	for i := range 64 {
		start, _ := t.entry(t.count * i / 64)
		sample = append(sample, start)
	}
	last, _ := t.entry(t.count - 1)
	checks := func(offset int) bool { return offset < len(code) && stackCheck(code[offset:]) != 0 }
	for start := 0; start+int(last) < len(code); start += 16 {
		if !checks(start + int(known)) {
			continue
		}
		n := 0
		for _, s := range sample {
			if checks(start + int(s)) {
				n++
			}
		}
		if n >= len(sample)/4 {
			return text.Addr + uint64(start), nil
		}
	}
	return 0, errors.New("its functions can't be found")
}
