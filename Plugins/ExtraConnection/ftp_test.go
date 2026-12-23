// 真实 FTP 服务只由 Linux 验证任务在临时目录和回环随机端口启动。
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestPassiveFTP(t *testing.T) {
	port := os.Getenv("ADMS_TEST_FTP_PORT")
	if port == "" {
		t.Skip("需要回环 FTP 测试服务")
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fs, err := connect(ctx, plan{Protocol: "ftp", IP: "127.0.0.1", Port: n, Username: "fixture", Password: os.Getenv("ADMS_TEST_FTP_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	run := func(action, path string, size int64, b []byte) error {
		return operate(bufio.NewReader(bytes.NewReader(b)), io.Discard, plan{Action: action, Path: path, Size: size}, fs)
	}
	if err = run("mkdir", "传输", 0, nil); err != nil {
		t.Fatal(err)
	}
	if err = run("mkdir", "传输/空目录", 0, nil); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0, 1, 2, 255}, 300000)
	if err = run("upload", "传输/data", int64(len(payload)), append(bytes.Clone(payload), 0xa5)); err != nil {
		t.Fatal(err)
	}
	if err = run("upload", "传输/data", 3, []byte("bad")); err == nil {
		t.Fatal("断流后覆盖了目标文件")
	}
	r, err := fs.open("传输/data")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	closed := r.Close()
	if err != nil || closed != nil || !bytes.Equal(got, payload) {
		t.Fatal("下载内容不一致")
	}
	var ack bytes.Buffer
	if err = operate(bufio.NewReader(bytes.NewReader([]byte{0xa5})), &ack, plan{Action: "upload", Path: "传输/zero"}, fs); err != nil {
		t.Fatal(err)
	}
	var uploaded reply
	if err = json.Unmarshal(ack.Bytes(), &uploaded); err != nil || !uploaded.OK || uploaded.Size == nil || *uploaded.Size != 0 {
		t.Fatalf("零字节文件缺少明确回执：%s", ack.Bytes())
	}
	ack.Reset()
	if err = operate(bufio.NewReader(bytes.NewReader(nil)), &ack, plan{Action: "list", Path: "传输/空目录"}, fs); err != nil {
		t.Fatal(err)
	}
	var empty reply
	if err = json.Unmarshal(ack.Bytes(), &empty); err != nil || !empty.OK || empty.Entries == nil || len(*empty.Entries) != 0 {
		t.Fatalf("空目录缺少明确回执：%s", ack.Bytes())
	}
	var listing bytes.Buffer
	if err = operate(bufio.NewReader(bytes.NewReader(nil)), &listing, plan{Action: "list", Path: "传输"}, fs); err != nil {
		t.Fatal(err)
	}
	var result reply
	if err = json.Unmarshal(listing.Bytes(), &result); err != nil || !result.OK || result.Entries == nil {
		t.Fatalf("目录回执无效：%s", listing.Bytes())
	}
	entries := make(map[string]entry)
	for _, v := range *result.Entries {
		entries[v.Name] = v
	}
	zero, ok := entries["zero"]
	if len(entries) != 3 || !ok || zero.Size != 0 || entries["data"].Size != int64(len(payload)) || !entries["空目录"].Directory {
		t.Fatalf("目录、大小或临时文件清理错误：%+v", entries)
	}
}
