// Copyright © 2017 VMware, Inc. All Rights Reserved.
// SPDX-License-Identifier: BSD-2-Clause
package rpc

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"time"
)

type tcpTransport struct {
	r       io.Reader
	wc      net.Conn
	timeout time.Duration
}

// Get the response from the conn, buffer the contents, and return a reader to
// it.
func (t *tcpTransport) recv() (io.ReadSeeker, error) {
	// ONC RPC 的记录可跨多个 TCP 片段；只有最高位为 1 才表示本条记录结束。
	const maxRecord = 8 << 20
	var record bytes.Buffer
	for fragments := 0; fragments < 4096; fragments++ {
		var hdr uint32
		if err := binary.Read(t.r, binary.BigEndian, &hdr); err != nil {
			return nil, err
		}
		size := int64(hdr & 0x7fffffff)
		if size > int64(maxRecord-record.Len()) {
			return nil, io.ErrShortBuffer
		}
		if _, err := io.CopyN(&record, t.r, size); err != nil {
			return nil, err
		}
		if hdr&0x80000000 != 0 {
			return bytes.NewReader(record.Bytes()), nil
		}
	}
	return nil, io.ErrShortBuffer
}

func (t *tcpTransport) Write(buf []byte) (int, error) {
	var hdr uint32 = uint32(len(buf)) | 0x80000000
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, hdr)
	if t.timeout != 0 {
		deadline := time.Now().Add(t.timeout)
		t.wc.SetWriteDeadline(deadline)
	}
	n, err := t.wc.Write(append(b, buf...))

	return n, err
}

func (t *tcpTransport) Close() error {
	return t.wc.Close()
}

func (t *tcpTransport) SetTimeout(d time.Duration) {
	t.timeout = d
	if d == 0 {
		var zeroTime time.Time
		t.wc.SetDeadline(zeroTime)
	}
}
