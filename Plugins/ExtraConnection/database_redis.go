package main

import (
    "bufio"
    "crypto/rand"
    "crypto/tls"
    "encoding/base64"
    "encoding/json"
    "errors"
    "io"
    "net"
    "net/netip"
    "strconv"
    "time"

    "github.com/gomodule/redigo/redis"
)

// SCAN 的 COUNT 只是提示，保留本批溢出的键。同一标签的下一页只能使用上次返回的令牌。
type redisScan struct {
    token, pattern, cursor string
    buffered [][]byte
    remaining int
}

type redisParams struct {
    Host, ServerName, Username, Password, Database, Payload, Cursor string
    Port, PageSize, MaxRows int
}

func (s *redisScan) page(c redis.Conn, p redisParams) (any,error) {
    if p.PageSize<1 || p.PageSize>500 || p.MaxRows<p.PageSize || p.MaxRows>10000 || len(p.Payload)>512 {return nil,invalid}
    if p.Cursor=="" { *s=redisScan{cursor:"0",pattern:p.Payload,remaining:p.MaxRows}; if s.pattern=="" {s.pattern="*"} } else if p.Cursor!=s.token || (p.Payload!="" && p.Payload!=s.pattern) {return nil,invalid}
    if len(s.buffered)==0 && (p.Cursor=="" || s.cursor!="0") {
        values,err:=redis.Values(c.Do("SCAN",s.cursor,"MATCH",s.pattern,"COUNT",p.PageSize)); if err!=nil{return nil,err}
        var keys [][]byte
        if _,err=redis.Scan(values,&s.cursor,&keys);err!=nil {return nil,err};s.buffered=keys
    }
    keys:=s.buffered[:min(p.PageSize,len(s.buffered),s.remaining)]; s.buffered=s.buffered[len(keys):]; s.remaining-=len(keys)
    rows:=make([]map[string]any,0,len(keys))
    total:=0
    for _,key:=range keys {if len(key)>(1<<20)-total {*s=redisScan{};return nil,invalid};total+=len(key)}
    // 管线一旦开始，必须收齐回复；中途发生错误时关闭连接，避免下次操作读取旧回复。
    drained:=false
    defer func(){if !drained {c.Close()}}()
    for _,key:=range keys {if err:=c.Send("TYPE",key);err!=nil{return nil,err};if err:=c.Send("TTL",key);err!=nil{return nil,err}}
    if err:=c.Flush();err!=nil{return nil,err}
    for _,key:=range keys {kind,err:=redis.String(c.Receive());if err!=nil{return nil,err}; ttl,err:=redis.Int64(c.Receive());if err!=nil{return nil,err};rows=append(rows,map[string]any{"name":string(key),"raw":base64.StdEncoding.EncodeToString(key),"type":kind,"ttl":ttl})}
    drained=true
    hasMore:=s.cursor!="0" || len(s.buffered)>0
    token:=""; if hasMore && s.remaining>0 {var buf [16]byte;if _,err:=rand.Read(buf[:]);err!=nil{return nil,err};token=base64.RawURLEncoding.EncodeToString(buf[:])};s.token=token
    return map[string]any{"keys":rows,"cursor":token,"truncated":hasMore && s.remaining==0},nil
}

func redisConnect(p redisParams)(redis.Conn,error){
    ip,err:=netip.ParseAddr(p.Host);if err!=nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Zone()!="" || p.Port<1 || p.Port>65535 || p.Username=="" || p.Password=="" {return nil,invalid}
    return dialRedisTLS(ip,p)
}

// 生产入口在调用前校验目标 IP；集成测试单独使用一次性回环实例验证相同 TLS 和认证路径。
func dialRedisTLS(ip netip.Addr,p redisParams)(redis.Conn,error){
    var err error
    db:=0;if p.Database!="" {db,err=strconv.Atoi(p.Database);if err!=nil || db<0 || db>65535{return nil,invalid}}
    name := p.ServerName; if name == "" { name = ip.String() } else if !registeredHostname.MatchString(name) || len(name)>253 { return nil, invalid }
    return redis.Dial("tcp",net.JoinHostPort(ip.String(),strconv.Itoa(p.Port)),redis.DialUseTLS(true),redis.DialTLSConfig(&tls.Config{MinVersion:tls.VersionTLS12,ServerName:name}),redis.DialConnectTimeout(8*time.Second),redis.DialTLSHandshakeTimeout(8*time.Second),redis.DialReadTimeout(120*time.Second),redis.DialWriteTimeout(8*time.Second),redis.DialUsername(p.Username),redis.DialPassword(p.Password),redis.DialDatabase(db))
}

func runRedisAgent(input io.Reader, output io.Writer){
    serveRedisAgent(input,output,redisConnect)
}

func serveRedisAgent(input io.Reader,output io.Writer,dial func(redisParams)(redis.Conn,error)){
    out:=json.NewEncoder(output); if out.Encode(map[string]bool{"ready":true})!=nil{return}
    var c redis.Conn;var scan redisScan;defer func(){if c!=nil{c.Close()}}();in:=bufio.NewScanner(input);in.Buffer(make([]byte,4096),192<<10)
    for in.Scan(){var q struct{ID int; Method string;Params redisParams};if json.Unmarshal(in.Bytes(),&q)!=nil{return};var result any;var err error
        switch {
        case (q.Method=="open_session" || q.Method=="test_connection") && c==nil:
            c,err=dial(q.Params);if err==nil{_,err=c.Do("PING");if err!=nil{c.Close();c=nil}};result=reply{OK:err==nil}
        case c==nil:err=invalid
        case q.Method=="keycommand":result,err=redisKeyCommand(c,q.Params.Payload)
        case q.Method=="keys":result,err=scan.page(c,q.Params)
        case q.Method=="value":
            var key []byte;key,err=base64.StdEncoding.DecodeString(q.Params.Payload);if err==nil {var value []byte;value,err=redis.Bytes(c.Do("GETRANGE",key,0,8192));result=map[string]any{"text":string(value[:min(8192,len(value))]),"truncated":len(value)>8192}}
        case q.Method=="createkey":var data struct{Name,Value string};if json.Unmarshal([]byte(q.Params.Payload),&data)!=nil || data.Name=="" || len(data.Name)>512 {err=invalid} else {var v any; v,err=c.Do("SET",data.Name,data.Value,"NX");if err==nil && v==nil{err=errors.New("键已存在")};result=reply{OK:err==nil}}
        default:err=invalid
        };r:=map[string]any{"id":q.ID};if err!=nil{r["error"]=map[string]string{"message":"操作未完成"}}else{r["result"]=result};if out.Encode(r)!=nil{return};if c!=nil && c.Err()!=nil{return}
    }
}
