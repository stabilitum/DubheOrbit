package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	ntlm "github.com/Azure/go-ntlmssp"
	"github.com/gofrs/uuid"
	"github.com/masterzen/winrm/soap"
)

// resourceOp 仅用于已授权的本机控制面。目标、WS-Addressing 头及认证信息不从负载 XML 中提取。
type resourceOp struct {
	URI       string
	Method    string
	Selectors map[string]string
	Payload   string
	Cursor    string
}

var xmlIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9.-]{0,127}$`)

const identNS = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"

func escaped(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// 只接受一个文档元素，拒绝 DTD、指令及多根文档，避免将负载拼入 SOAP 头或其他操作。
func document(s string) (xml.Name, bool) {
	var root xml.Name
	d := xml.NewDecoder(strings.NewReader(s))
	depth := 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			return root, depth == 0 && root.Local != ""
		}
		if err != nil {
			return root, false
		}
		switch t := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if root.Local != "" {
					return root, false
				}
				root = t.Name
			}
			depth++
			if depth > 64 {
				return root, false
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return root, false
			}
		case xml.Directive:
			return root, false
		case xml.ProcInst:
			if t.Target != "xml" || root.Local != "" {
				return root, false
			}
		}
	}
}

func resourceEnvelope(endpoint, id, action string, op resourceOp) (string, error) {
	body, verb := "", ""
	if action != "identify" {
		u, e := url.Parse(op.URI)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" || len(op.URI) > 2048 {
			return "", invalid
		}
	}
	if len(op.Payload) > 64<<10 || len(op.Cursor) > 8192 || len(op.Selectors) > 32 {
		return "", invalid
	}
	switch action {
	case "identify":
		if op.URI != "" || len(op.Selectors) != 0 {
			return "", invalid
		}
		verb = strings.TrimSuffix(identNS, ".xsd") + "/Identify"
		body = `<i:Identify xmlns:i="` + identNS + `"/>`
	case "get", "delete", "create", "put":
		verb = soap.NS_TRANSFER + "/" + strings.ToUpper(action[:1]) + action[1:]
	case "invoke":
		if !xmlIdentifier.MatchString(op.Method) {
			return "", invalid
		}
		verb = strings.TrimRight(op.URI, "/") + "/" + op.Method
	case "enumerate":
		verb = soap.NS_ENUM + "/Enumerate"
		body = `<n:Enumerate/>`
	case "pull", "release":
		if op.Cursor == "" {
			return "", invalid
		}
		v := strings.ToUpper(action[:1]) + action[1:]
		verb = soap.NS_ENUM + "/" + v
		body = "<n:" + v + "><n:EnumerationContext>" + escaped(op.Cursor) + "</n:EnumerationContext>"
		if action == "pull" {
			body += "<n:MaxElements>64</n:MaxElements>"
		}
		body += "</n:" + v + ">"
	default:
		return "", invalid
	}
	if action == "create" || action == "put" || action == "invoke" {
		if _, ok := document(op.Payload); !ok || strings.Contains(op.Payload, "<?") {
			return "", invalid
		}
		body = op.Payload
	} else if op.Payload != "" {
		return "", invalid
	}
	if (op.Method != "" && action != "invoke") || (op.Cursor != "" && action != "pull" && action != "release") {
		return "", invalid
	}
	var h strings.Builder
	if op.URI != "" {
		fmt.Fprintf(&h, "<w:ResourceURI>%s</w:ResourceURI>", escaped(op.URI))
	}
	if len(op.Selectors) > 0 {
		keys := make([]string, 0, len(op.Selectors))
		for k, v := range op.Selectors {
			if !xmlIdentifier.MatchString(k) || len(v) > 2048 {
				return "", invalid
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		h.WriteString("<w:SelectorSet>")
		for _, k := range keys {
			fmt.Fprintf(&h, `<w:Selector Name="%s">%s</w:Selector>`, k, escaped(op.Selectors[k]))
		}
		h.WriteString("</w:SelectorSet>")
	}
	return fmt.Sprintf(`<s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:w="%s" xmlns:n="%s"><s:Header><a:To>%s</a:To><a:ReplyTo><a:Address>%s/role/anonymous</a:Address></a:ReplyTo><a:Action>%s</a:Action><a:MessageID>%s</a:MessageID><w:MaxEnvelopeSize>512000</w:MaxEnvelopeSize><w:OperationTimeout>PT30S</w:OperationTimeout>%s</s:Header><s:Body>%s</s:Body></s:Envelope>`, soap.NS_SOAP_ENV, soap.NS_ADDRESSING, soap.NS_WSMAN_DMTF, soap.NS_ENUM, escaped(endpoint), soap.NS_ADDRESSING, escaped(verb), escaped(id), h.String(), body), nil
}

const maxEnvelope = 512000

// NTLM 需要复用同一 TCP 连接；在下一次握手之前完整消费并关闭短小的 401 响应体。
// 同一上限也用于成功响应和 fault，避免恶意或损坏的响应耗尽单实例内存。
type envelopeTransport struct{ underlying http.RoundTripper }

func (t envelopeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.underlying.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxEnvelope+1))
	if err != nil || len(b) > maxEnvelope {
		return nil, invalid
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

func winResource(ctx context.Context, p plan, w io.Writer) error {
	if p.Management == nil || p.Command != "" || p.Stdin != "" || p.Username == "" {
		return invalid
	}
	identity := p.Identity
	if identity == "" {
		identity = p.IP
	}
	port := strconv.Itoa(p.Port)
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(identity, port), Path: "/wsman"}
	id, err := uuid.NewV4()
	if err != nil {
		return err
	}
	msg, err := resourceEnvelope(endpoint.String(), "uuid:"+id.String(), p.Action, *p.Management)
	if err != nil {
		return err
	}
	dial := net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: identity}, MaxConnsPerHost: 1, ResponseHeaderTimeout: 40 * time.Second, MaxResponseHeaderBytes: 64 << 10, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != endpoint.Host {
			return nil, invalid
		}
		return dial.DialContext(ctx, "tcp", net.JoinHostPort(p.IP, port))
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: ntlm.Negotiator{RoundTripper: envelopeTransport{tr}}, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(p.Username, p.Password)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return writeEnvelope(w, resp.StatusCode, resp.Body)
}

func writeEnvelope(w io.Writer, status int, r io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(r, maxEnvelope+1))
	if err != nil || len(data) > maxEnvelope {
		return invalid
	}
	root, ok := document(string(data))
	if !ok || root != (xml.Name{Space: soap.NS_SOAP_ENV, Local: "Envelope"}) {
		return invalid
	}
	var env struct {
		Body *struct {
			Fault *struct{} `xml:"http://www.w3.org/2003/05/soap-envelope Fault"`
		} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
	}
	if xml.Unmarshal(data, &env) != nil || env.Body == nil {
		return invalid
	}
	return json.NewEncoder(w).Encode(struct {
		OK       bool   `json:"ok"`
		Envelope string `json:"envelope"`
		Status   int    `json:"status"`
	}{status >= 200 && status < 300 && env.Body.Fault == nil, string(data), status})
}
