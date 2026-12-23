package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gomodule/redigo/redis"
)

func workspaceFrame(t *testing.T, p plan) []byte {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil { t.Fatal(err) }
	frame := make([]byte, 4, len(data)+4)
	binary.BigEndian.PutUint32(frame,uint32(len(data)))
	return append(frame,data...)
}

func TestSocketActionsAreIsolated(t *testing.T) {
	p := plan{Protocol:"db:postgres", Action:"database_open", IP:"192.0.2.1",Port:5432,Username:"test",Password:"test"}
	if !validDatabasePlan(p,"database_open") {t.Fatal("测试计划无效")}
	if err:=serve(bytes.NewReader(workspaceFrame(t,p)),io.Discard); !errors.Is(err,invalid){t.Fatal("短请求入口接受了长会话")}
	for _,p:=range []plan{{Action:"capabilities"},{Action:"workspace_status",Password:"unexpected"}} {
		server, client := net.Pipe()
		result:=make(chan error,1)
		go func(){defer server.Close();result<-serveWorkspace(server)}()
		client.SetDeadline(time.Now().Add(2*time.Second))
		_,err:=client.Write(workspaceFrame(t,p));client.Close()
		if err!=nil || !errors.Is(<-result,invalid){t.Fatal("长会话入口接受了不合法的请求")}
	}
}

func TestWorkspaceActionBoundToProfile(t *testing.T) {
	q:=databaseOperation{ID:2,Action:"query",PageSize:2,MaxRows:4,Timeout:1,SQL:"select 1"}
	for _,p:=range []string{"db:redis","db:mongodb","db:sqlite","db:unknown"} {if _,_,err:=q.rpc(p);err==nil{t.Fatalf("%s 接受了不支持的 SQL 请求",p)}}
	if _,_,err:=q.rpc("db:postgres");err!=nil{t.Fatal(err)}
	q.Action,q.SQL,q.Schema,q.Table,q.Payload="grid","","public","example","{}"
	for _,p:=range []string{"db:mysql","db:mariadb"} { method,_,err:=q.rpc(p);if err!=nil || method!="adms_mysql_grid" {t.Fatalf("%s 方言错误",p)} }
	for _,p:=range []string{"db:cloudberry","db:gaussdb","db:kwdb","db:kingbase","db:tidb","db:custom_mysql"} {if _,_,err:=q.rpc(p);err==nil{t.Fatalf("%s 错误继承了表格编辑能力",p)}}
}

func TestObjectPagesRespectResultLimit(t *testing.T) {
    for _, protocol := range []string{"db:postgres", "db:oracle", "db:mysql", "db:snowflake"} {
        q := databaseOperation{ID:2, Action:"tables", Schema:"example", PageSize:10, MaxRows:23, Offset:20, Timeout:3}
        method, params, err := q.rpc(protocol)
        if err != nil || method != "list_tables" || params["limit"] != 3 || params["offset"] != 20 {t.Fatal("末页未按剩余额度收窄：",protocol)}
        q.Offset = 23
        method, _, err = q.rpc(protocol)
        if err != nil || method != "" {t.Fatal("达到上限后不应再调用驱动：",protocol)}
    }
}

func TestPgWireProfileDefaults(t *testing.T) {
	for protocol, database := range map[string]string{"db:postgres":"postgres"} {
		p := plan{Action:"database_test", Protocol:protocol, IP:"192.0.2.1", Port:5432, Username:"fixture", Password:"fixture"}
		if !validDatabasePlan(p,p.Action) || connectionParams(p)["database"] != database { t.Fatal("预设默认数据库错误：", protocol) }
		p.Database = "user_db"
		if connectionParams(p)["database"] != p.Database { t.Fatal("覆盖了用户明确登记的数据库名：", protocol) }
	}
}

func TestDatabaseCertificateName(t *testing.T) {
	p := plan{Action:"database_open", Protocol:"db:mysql", IP:"192.0.2.1", ServerName:"db.example.test", Port:3306, Username:"fixture", Password:"fixture"}
	if !validDatabasePlan(p, p.Action) || connectionParams(p)["host"] != p.ServerName { t.Fatal("JDBC 未使用登记的证书名") }
	p.Protocol, p.Database = "db:oracle", "XE"
	oracle := connectionParams(p)
	if !validDatabasePlan(p,p.Action) || oracle["host"] != p.ServerName || oracle["adms_pinned_ip"] != p.IP || oracle["url_params"] != "SSL=true&SSL+VERIFY=true" { t.Fatal("Oracle 必须分别绑定拨号地址与证书名") }
	p.Protocol, p.Database = "db:redis", ""
	if !validDatabasePlan(p, p.Action) || connectionParams(p)["host"] != p.IP || connectionParams(p)["serverName"] != p.ServerName { t.Fatal("Redis 必须分别设置拨号地址与证书名") }
	for _, name := range []string{"db.example\n127.0.0.1", "remote:1433", "host?sslmode=disable"} {
		p.ServerName = name
		if validDatabasePlan(p, p.Action) { t.Fatal("接受了非法证书名") }
	}
}

func TestMongoWorkspaceDocuments(t *testing.T) {
	original := `{"_id":{"$numberLong":"9007199254740993"},"v":1}`
	replacement := `{"_id":{"$numberLong":"9007199254740993"},"v":2}`
	payload, err := json.Marshal(map[string]string{"original":original, "replacement":replacement})
	if err != nil { t.Fatal(err) }
	q := databaseOperation{ID:2, Action:"replace", Schema:"example", Table:"docs", Payload:string(payload), PageSize:10, MaxRows:25, Timeout:3}
	method, params, err := q.rpc("db:mongodb")
	if err != nil || method != "adms_mongo_replace" || params["original"] != original || params["replacement"] != replacement { t.Fatal("替换请求未保留扩展 JSON") }
	if _, _, err := q.rpc("db:mongodb-legacy"); err == nil { t.Fatal("旧版不应接受文档替换") }
	for _, body := range []string{`{}`, `{"Original":"{}","replacement":"{}"}`, `{"original":"bad","replacement":"{}"}`, `{"original":{"_id":1},"replacement":"{}"}`} {
		q.Payload = body
		if _, _, err := q.rpc("db:mongodb"); err == nil { t.Fatal("接受了无效文档替换") }
	}
	q.Action, q.Offset, q.Payload = "documents", 22, "{}"
	method, params, err = q.rpc("db:mongodb")
	if err != nil || method != "adms_mongo_documents" || params["limit"] != 3 || params["skip"] != 22 || params["timeout"] != 3 { t.Fatal("分页未使用会话限制") }
	q.Offset = q.MaxRows
	if _, _, err := q.rpc("db:mongodb"); err == nil { t.Fatal("超过会话结果限制仍可翻页") }
}

type redisPageProbe struct {
	redis.Conn
	sent int
	closed bool
}
func (c *redisPageProbe) Send(string,...any) error { c.sent++; return nil }
func (c *redisPageProbe) Flush() error {return nil}
func (c *redisPageProbe) Receive()(any,error){return nil,io.ErrUnexpectedEOF}
func (c *redisPageProbe) Close()error{c.closed=true;return nil}

func TestRedisPageDoesNotLeakReplies(t *testing.T) {
	for _,over:=range []bool{true,false} {
		keys:=[][]byte{[]byte("a"),[]byte("b")};if over{keys[1]=make([]byte,1<<20)}
		s:=redisScan{token:"page",cursor:"0",remaining:2,buffered:keys}
		c:=new(redisPageProbe);_,err:=s.page(c,redisParams{Cursor:"page",PageSize:2,MaxRows:2})
		if err==nil || (over && (c.sent!=0 || c.closed)) || (!over && (c.sent!=4 || !c.closed)){t.Fatalf("管线错误处理不符：超限=%t 发送=%d 关闭=%t",over,c.sent,c.closed)}
	}
}
