package rpc

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestAdmsFragmentedRecord(t *testing.T) {
	var wire bytes.Buffer
	for i, part := range []string{"directory-", "reply", "next"} {
		mark := uint32(len(part))
		if i != 0 {
			mark |= 0x80000000
		}
		if err := binary.Write(&wire, binary.BigEndian, mark); err != nil {
			t.Fatal(err)
		}
		wire.WriteString(part)
	}
	transport := tcpTransport{r: &wire}
	for _, want := range []string{"directory-reply", "next"} {
		record, err := transport.recv()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(record)
		if err != nil || string(got) != want {
			t.Fatalf("RPC 记录边界错误：%q，%v", got, err)
		}
	}
}
