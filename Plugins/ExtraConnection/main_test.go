package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestUploadNeedsCommit(t *testing.T) {
	for _, item := range []struct {
		body string
		size int64
		ok   bool
	}{{"data\xa5", 4, true}, {"dat", 4, false}, {"data", 4, false}, {"data!", 4, false}, {"\xa5", 0, true}} {
		moved, removed := false, false
		var stored bytes.Buffer
		fs := remoteFS{put: func(_ string, r io.Reader) error { _, e := io.Copy(&stored, r); return e }, remove: func(string) error { removed = true; return nil }, rename: func(a, b string) error {
			if a == b || b != "folder/dst" || !strings.HasPrefix(a, "folder/.adms-") {
				t.Fatalf("临时文件不在同一目录: %q, %q", a, b)
			}
			moved = true
			return nil
		}}
		e := operate(bufio.NewReader(strings.NewReader(item.body)), io.Discard, plan{Action: "upload", Path: "folder/dst", Size: item.size}, fs)
		if (e == nil) != item.ok || moved != item.ok || !removed {
			t.Fatalf("提交状态不符: %v, %v, %v", e, moved, removed)
		}
	}
}
func TestReadPlanBoundary(t *testing.T) {
	for _, p := range []plan{{Action: "capabilities", IP: "192.0.2.2", Port: 21, Path: "."}, {IP: "127.0.0.1", Port: 21, Path: "."}, {IP: "::ffff:127.0.0.1", Port: 21, Path: "."}, {IP: "192.0.2.2", Port: 21, Path: "../outside"}, {IP: "192.0.2.2", Port: 21, Path: "folder\\dst"}, {IP: "192.0.2.2", Port: 21, Path: "file", Size: maxSize + 1}} {
		var wire bytes.Buffer
		data, _ := json.Marshal(p)
		binary.Write(&wire, binary.BigEndian, uint32(len(data)))
		wire.Write(data)
		if _, e := readPlan(&wire); e == nil {
			t.Fatalf("未拒绝非法请求: %+v", p)
		}
	}
}

type failingReader struct{}

func (failingReader) Read(p []byte) (int, error) { return copy(p, "abc"), errors.New("模拟断流") }
func TestDownloadCommitFrame(t *testing.T) {
	for _, item := range []struct {
		r  io.Reader
		ok bool
	}{{strings.NewReader("abc"), true}, {failingReader{}, false}} {
		var out bytes.Buffer
		e := sendDownload(&out, item.r)
		if (e == nil) != item.ok || len(out.Bytes()) != 7+map[bool]int{true: 4}[item.ok] || binary.BigEndian.Uint32(out.Bytes()) != 3 || string(out.Bytes()[4:7]) != "abc" {
			t.Fatal("下载结束标志错误")
		}
	}
}

func TestOutputIsDrainedAfterLimit(t *testing.T) {
	var b limitedOutput
	input := strings.Repeat("x", outputLimit+8)
	n, err := io.Copy(&b, strings.NewReader(input))
	if err != nil || n != int64(len(input)) || len(b.String()) != outputLimit || !b.truncated {
		t.Fatal("长输出没有完整排空或未标记截断")
	}
}
