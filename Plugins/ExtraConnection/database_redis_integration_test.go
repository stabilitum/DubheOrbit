package main

import (
    "encoding/base64"
    "encoding/json"
    "io"
    "net/netip"
    "os"
    "strconv"
    "testing"

    "github.com/gomodule/redigo/redis"
)

func TestRedisAgentTLS(t *testing.T){
    raw:=os.Getenv("ADMS_TEST_REDIS_PORT");if raw==""{t.Skip("需要一次性 Redis 实例")}
    port,err:=strconv.Atoi(raw);if err!=nil{t.Fatal(err)}
    p:=redisParams{Host:"127.0.0.1",ServerName:"dbx-redis.test",Username:"fixture",Password:os.Getenv("ADMS_TEST_REDIS_PASSWORD"),Port:port}
    if _,err:=redisConnect(p);err==nil{t.Fatal("生产入口不应允许回环")}
    in,writer:=io.Pipe();reader,out:=io.Pipe();defer writer.Close();defer reader.Close()
    go func(){defer out.Close();defer in.Close();serveRedisAgent(in,out,func(p redisParams)(redis.Conn,error){return dialRedisTLS(netip.MustParseAddr("127.0.0.1"),p)})}()
    responses,requests:=json.NewDecoder(reader),json.NewEncoder(writer)
    var ready struct{Ready bool};if responses.Decode(&ready)!=nil || !ready.Ready{t.Fatal("Agent 未启动")}
    id:=0;call:=func(method string,params redisParams,wantOK bool)json.RawMessage{t.Helper();id++;if err:=requests.Encode(map[string]any{"id":id,"method":method,"params":params});err!=nil{t.Fatal(err)};var r struct{ID int;Error,Result json.RawMessage};if responses.Decode(&r)!=nil || r.ID!=id || (r.Error==nil)!=wantOK{t.Fatalf("%s 响应不符",method)};return r.Result}
    badName:=p;badName.ServerName="other.test";call("test_connection",badName,false)
    bad:=p;bad.Password+="wrong";call("test_connection",bad,false);call("open_session",p,true)
    for _,name:=range []string{"alpha","beta","gamma"}{data,_:=json.Marshal(map[string]string{"Name":name,"Value":"中文"});call("createkey",redisParams{Payload:string(data)},true);call("createkey",redisParams{Payload:string(data)},false)}
    pages:=redisParams{PageSize:1,MaxRows:3};seen:=map[string]bool{}
    for i:=0;i<16;i++{var page struct{Keys []struct{Name,Raw,Type string;TTL int};Cursor string};if err:=json.Unmarshal(call("keys",pages,true),&page);err!=nil{t.Fatal(err)};for _,k:=range page.Keys{if k.Type!="string" || k.TTL!=-1 || k.Raw!=base64.StdEncoding.EncodeToString([]byte(k.Name)){t.Fatal("键详情错误")};seen[k.Name]=true};if page.Cursor==""{break};pages.Cursor=page.Cursor}
    if !seen["alpha"] || !seen["beta"] || !seen["gamma"]{t.Fatal("分页丢失键")}
    var value struct{Text string};if err:=json.Unmarshal(call("value",redisParams{Payload:base64.StdEncoding.EncodeToString([]byte("beta"))},true),&value);err!=nil || value.Text!="中文"{t.Fatal("字符串值不匹配")}
    check:=func(payload,want string){t.Helper();var v struct{Value json.RawMessage};if err:=json.Unmarshal(call("keycommand",redisParams{Payload:payload},true),&v);err!=nil || string(v.Value)!=want{t.Fatalf("单键命令结果不符：%s",v.Value)}}
    check(`{"command":"TYPE","key":"beta"}`,`"string"`)
    check(`{"command":"STRLEN","key":"beta"}`,"6")
    check(`{"command":"PTTL","key":"beta"}`,"-1")
    check(`{"command":"EXISTS","key":"missing"}`,"0")
    check(`{"command":"GETRANGE","key":"beta","start":3,"length":3}`,`"文"`)
    check(`{"command":"GETRANGE","key":"beta","start":0,"length":1}`,`"5A=="`)
    for _,payload:=range []string{`{"command":"CONFIG","key":"beta"}`,`{"command":"GETRANGE","key":"beta","start":0,"length":8193}`,`{"command":"GETRANGE","key":"beta","start":-1,"length":1}`,`{"command":"TTL","key":"beta","length":1}`,`{"command":"TYPE"}`,`{"command":"TYPE","key":"beta","host":"other"}`} {call("keycommand",redisParams{Payload:payload},false)}
    check(`{"command":"EXISTS","key":"beta"}`,"1")
}
