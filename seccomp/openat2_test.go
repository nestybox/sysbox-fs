//
// Copyright 2019-2025 Nestybox, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package seccomp

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"testing"

	libseccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

const (
	openat2TestPathAddr = 0x1000
	openat2TestHowAddr  = 0x2000
)

// openat2MemParser serves the open_how struct of a single openat2 call and
// records which syscall arguments the tracer reads.
type openat2MemParser struct {
	how       []byte
	failHow   bool
	pathReads int
	howReads  int
	howSizes  []int
}

// ReadSyscallStringArgs fails the path read, so that processOpenat2 stops
// before it needs the process service, which these tests leave unset.
func (mp *openat2MemParser) ReadSyscallStringArgs(pid uint32, elems []memParserDataElem) ([]string, error) {
	if len(elems) != 1 || elems[0].addr != openat2TestPathAddr {
		return nil, errors.New("unexpected string read")
	}
	mp.pathReads++
	return nil, errors.New("path read")
}

// ReadSyscallBytesArgs zero-fills a read beyond the struct, as a caller with a
// larger open_how would pass.
func (mp *openat2MemParser) ReadSyscallBytesArgs(pid uint32, elems []memParserDataElem) ([]string, error) {
	if len(elems) != 1 || elems[0].addr != openat2TestHowAddr {
		return nil, errors.New("unexpected bytes read")
	}
	mp.howReads++
	mp.howSizes = append(mp.howSizes, elems[0].size)
	if mp.failHow {
		return nil, errors.New("open_how read")
	}
	how := make([]byte, elems[0].size)
	copy(how, mp.how)
	return []string{string(how)}, nil
}

func (mp *openat2MemParser) WriteSyscallBytesArgs(pid uint32, elems []memParserDataElem) error {
	return errors.New("unexpected write")
}

func openat2TestHow(flags, mode, resolve uint64) []byte {
	how := make([]byte, openHowSizeVer0)
	binary.LittleEndian.PutUint64(how[0:8], flags)
	binary.LittleEndian.PutUint64(how[8:16], mode)
	binary.LittleEndian.PutUint64(how[16:24], resolve)
	return how
}

func openat2TestRequest(howSize uint64) *sysRequest {
	return &sysRequest{
		ID:  42,
		Pid: 1,
		Data: libseccomp.ScmpNotifData{
			Args: []uint64{3, openat2TestPathAddr, openat2TestHowAddr, howSize},
		},
	}
}

func TestProcessOpenat2ResolveFastPath(t *testing.T) {
	tests := []struct {
		name    string
		resolve uint64
		emulate bool
	}{
		{"no resolve flags", 0, false},
		{"RESOLVE_BENEATH, as GNU tar extracts", RESOLVE_BENEATH, false},
		{"runc procfs lookup", RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS, true},
		{"RESOLVE_NO_XDEV", RESOLVE_NO_XDEV, true},
		{"RESOLVE_BENEATH|RESOLVE_NO_XDEV", RESOLVE_BENEATH | RESOLVE_NO_XDEV, true},
		{"RESOLVE_NO_MAGICLINKS", RESOLVE_NO_MAGICLINKS, true},
		{"RESOLVE_NO_SYMLINKS", RESOLVE_NO_SYMLINKS, true},
		{"RESOLVE_IN_ROOT", RESOLVE_IN_ROOT, true},
		{"RESOLVE_CACHED", RESOLVE_CACHED, true},
		{"RESOLVE_BENEATH|RESOLVE_CACHED", RESOLVE_BENEATH | RESOLVE_CACHED, true},
		{"unknown flag", 1 << 40, true},
		{"unknown flag with RESOLVE_BENEATH", RESOLVE_BENEATH | 1<<40, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := openat2NeedsEmulation(tt.resolve); got != tt.emulate {
				t.Fatalf("openat2NeedsEmulation(%#x) = %v, want %v", tt.resolve, got, tt.emulate)
			}

			mp := &openat2MemParser{how: openat2TestHow(unix.O_RDONLY|unix.O_DIRECTORY, 0, tt.resolve)}
			tracer := &syscallTracer{memParser: mp}

			resp, err := tracer.processOpenat2(openat2TestRequest(openHowSizeVer0), -1, nil)
			if err != nil {
				t.Fatalf("processOpenat2() error = %v", err)
			}
			if resp.ID != 42 {
				t.Errorf("response ID = %d, want 42", resp.ID)
			}
			if mp.howReads != 1 {
				t.Errorf("open_how read %d times, want 1", mp.howReads)
			}

			if tt.emulate {
				// The full handler reads the path next; the fake fails that read.
				if mp.pathReads != 1 {
					t.Errorf("path read %d times, want 1", mp.pathReads)
				}
				if resp.Flags != 0 || resp.Error != int32(syscall.EPERM) {
					t.Errorf("response = %+v, want the EPERM of a failed path read", resp)
				}
				return
			}

			if mp.pathReads != 0 {
				t.Errorf("path read %d times, want 0", mp.pathReads)
			}
			if resp.Flags != libseccomp.NotifRespFlagContinue || resp.Error != 0 || resp.Val != 0 {
				t.Errorf("response = %+v, want continue", resp)
			}
		})
	}
}

func TestProcessInline(t *testing.T) {
	const arch = libseccomp.ArchAMD64
	const openat2Nr, mountNr = libseccomp.ScmpSyscall(437), libseccomp.ScmpSyscall(165)
	page := uint64(os.Getpagesize())

	tests := []struct {
		name     string
		syscall  libseccomp.ScmpSyscall
		size     uint64
		resolve  uint64
		failHow  bool
		answer   bool
		howReads int
	}{
		{"RESOLVE_BENEATH", openat2Nr, openHowSizeVer0, RESOLVE_BENEATH, false, true, 1},
		{"no resolve flags", openat2Nr, openHowSizeVer0, 0, false, true, 1},
		{"larger open_how", openat2Nr, page, RESOLVE_BENEATH, false, true, 1},
		{"runc procfs lookup", openat2Nr, openHowSizeVer0, RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS, false, false, 1},
		{"RESOLVE_IN_ROOT", openat2Nr, openHowSizeVer0, RESOLVE_IN_ROOT, false, false, 1},
		{"unknown flag", openat2Nr, openHowSizeVer0, RESOLVE_BENEATH | 1<<40, false, false, 1},
		{"failed open_how read", openat2Nr, openHowSizeVer0, RESOLVE_BENEATH, true, false, 1},
		{"short size", openat2Nr, openHowSizeVer0 - 1, RESOLVE_BENEATH, false, false, 0},
		{"size over a page", openat2Nr, page + 1, RESOLVE_BENEATH, false, false, 0},
		{"other syscall", mountNr, openHowSizeVer0, RESOLVE_BENEATH, false, false, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &openat2MemParser{how: openat2TestHow(unix.O_RDONLY, 0, tt.resolve), failHow: tt.failHow}
			tracer := &syscallTracer{
				memParser: mp,
				syscalls: map[seccompArchSyscallPair]string{
					{arch, openat2Nr}: "openat2",
					{arch, mountNr}:   "mount",
				},
			}
			req := openat2TestRequest(tt.size)
			req.Data.Arch = arch
			req.Data.Syscall = tt.syscall

			resp := tracer.processInline(req)

			if mp.pathReads != 0 {
				t.Errorf("path read %d times, want 0", mp.pathReads)
			}
			if mp.howReads != tt.howReads {
				t.Errorf("open_how read %d times, want %d", mp.howReads, tt.howReads)
			}
			for _, size := range mp.howSizes {
				if size != openHowSizeVer0 {
					t.Errorf("open_how read with size %d, want %d", size, openHowSizeVer0)
				}
			}

			if !tt.answer {
				if resp != nil {
					t.Errorf("processInline() = %+v, want nil so that process() handles it", resp)
				}
				return
			}
			if resp == nil {
				t.Fatalf("processInline() = nil, want continue")
			}
			if resp.ID != 42 || resp.Flags != libseccomp.NotifRespFlagContinue || resp.Error != 0 || resp.Val != 0 {
				t.Errorf("processInline() = %+v, want continue for ID 42", resp)
			}
		})
	}
}
