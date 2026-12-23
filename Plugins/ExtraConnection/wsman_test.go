package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/masterzen/winrm/soap"
)

func TestWinResourceRequests(t *testing.T) {
	const uri = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_OperatingSystem"
	for _, c := range []struct {
		action string
		op     resourceOp
		valid  bool
	}{
		{"identify", resourceOp{}, true}, {"get", resourceOp{URI: uri, Selectors: map[string]string{"Name": "x<&"}}, true}, {"enumerate", resourceOp{URI: uri}, true}, {"pull", resourceOp{URI: uri, Cursor: "abcd"}, true}, {"release", resourceOp{URI: uri, Cursor: "abcd"}, true}, {"pull", resourceOp{URI: uri}, false}, {"put", resourceOp{URI: uri, Payload: "<a/><b/>"}, false}, {"invoke", resourceOp{URI: uri, Method: "Invalid/Verb", Payload: "<a/>"}, false}, {"create", resourceOp{URI: uri, Payload: "<!DOCTYPE a><a/>"}, false}, {"delete", resourceOp{URI: uri, Payload: "<a/>"}, false}, {"get", resourceOp{URI: uri, Selectors: map[string]string{"x<": "bad"}}, false}, {"invoke", resourceOp{URI: uri, Method: "GetOwner", Payload: "<p/>"}, true},
	} {
		msg, err := resourceEnvelope("https://test:5986/wsman", "uuid:fixture", c.action, c.op)
		if (err == nil) != c.valid {
			t.Fatalf("%s: %v", c.action, err)
		}
		if c.valid {
			root, ok := document(msg)
			if !ok || root != (xml.Name{Space: soap.NS_SOAP_ENV, Local: "Envelope"}) {
				t.Fatalf("%s 信封无效", c.action)
			}
			if c.action == "get" && !strings.Contains(msg, "x&lt;&amp;") {
				t.Fatal("选择器未转义")
			}
		}
	}
}

func TestWinResourceResponses(t *testing.T) {
	header := `<s:Envelope xmlns:s="` + soap.NS_SOAP_ENV + `"><s:Body>`
	footer := `</s:Body></s:Envelope>`
	for _, c := range []struct {
		status         int
		body           string
		valid, success bool
	}{
		{200, header + `<Identity/>` + footer, true, true},
		{201, header + `<ResourceCreated/>` + footer, true, true},
		{200, header + `<s:Fault/>` + footer, true, false},
		{500, header + `<s:Fault/>` + footer, true, false},
		{200, `<Envelope><Body/></Envelope>`, false, false},
		{200, header + strings.Repeat("x", maxEnvelope) + footer, false, false},
	} {
		var result bytes.Buffer
		err := writeEnvelope(&result, c.status, strings.NewReader(c.body))
		if (err == nil) != c.valid {
			t.Fatalf("状态 %d，信封验证结果错误：%v", c.status, err)
		}
		if err != nil {
			continue
		}
		var v struct {
			OK       bool
			Status   int
			Envelope string
		}
		if json.Unmarshal(result.Bytes(), &v) != nil || v.OK != c.success || v.Status != c.status || v.Envelope != c.body {
			t.Fatalf("状态 %d，响应映射错误", c.status)
		}
	}
}
