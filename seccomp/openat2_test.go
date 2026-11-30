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
	pathReads int
	howReads  int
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
// larger open_how would pass. It refuses reads above 1 MiB, which the tracer
// must never attempt.
func (mp *openat2MemParser) ReadSyscallBytesArgs(pid uint32, elems []memParserDataElem) ([]string, error) {
	if len(elems) != 1 || elems[0].addr != openat2TestHowAddr {
		return nil, errors.New("unexpected bytes read")
	}
	mp.howReads++
	if elems[0].size < 0 || elems[0].size > 1<<20 {
		return nil, errors.New("unbounded open_how read")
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

func TestProcessOpenat2HowSize(t *testing.T) {
	page := uint64(os.Getpagesize())
	tests := []struct {
		name string
		size uint64
		read bool
	}{
		{"zero", 0, false},
		{"one byte", 1, false},
		{"one byte short", openHowSizeVer0 - 1, false},
		{"first version", openHowSizeVer0, true},
		{"one page", page, true},
		{"one byte over a page", page + 1, false},
		{"1 TiB", 1 << 40, false},
		{"negative as int", 1 << 63, false},
		{"all ones", ^uint64(0), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &openat2MemParser{how: openat2TestHow(unix.O_RDONLY, 0, RESOLVE_NO_XDEV)}
			tracer := &syscallTracer{memParser: mp}

			resp, err := tracer.processOpenat2(openat2TestRequest(tt.size), -1, nil)
			if err != nil {
				t.Fatalf("processOpenat2() error = %v", err)
			}
			if resp.ID != 42 {
				t.Errorf("response ID = %d, want 42", resp.ID)
			}

			if tt.read {
				// The handler goes on to read the arguments; the fake fails
				// the first read.
				if mp.pathReads+mp.howReads == 0 {
					t.Errorf("no argument read, want the handler to read them")
				}
				if resp.Flags != 0 || resp.Error != int32(syscall.EPERM) {
					t.Errorf("response = %+v, want the EPERM of a failed read", resp)
				}
				return
			}

			// The kernel rejects the size itself.
			if mp.pathReads != 0 || mp.howReads != 0 {
				t.Errorf("read the path %d times and open_how %d times, want no reads", mp.pathReads, mp.howReads)
			}
			if resp.Flags != libseccomp.NotifRespFlagContinue || resp.Error != 0 || resp.Val != 0 {
				t.Errorf("response = %+v, want continue", resp)
			}
		})
	}
}
