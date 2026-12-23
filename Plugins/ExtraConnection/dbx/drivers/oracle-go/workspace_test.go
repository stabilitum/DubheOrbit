package main

import (
    "context"
    "net"
    "testing"
)

func TestWorkspaceDialerPinsOneAuthenticatedEndpoint(t *testing.T){
    listener,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil{t.Fatal(err)};defer listener.Close()
    _,port,err:=net.SplitHostPort(listener.Addr().String());if err!=nil{t.Fatal(err)}
    target:=net.JoinHostPort("oracle.invalid",port);d:=workspaceDialer{target:target,pinned:listener.Addr().String()}
    if _,err=d.DialContext(context.Background(),"unix",target);err==nil{t.Fatal("接受了 Unix 重定向")}
    if _,err=d.DialContext(context.Background(),"tcp","localhost:0");err==nil{t.Fatal("接受了不同的目标")}
    c,err:=d.DialContext(context.Background(),"tcp",target);if err!=nil{t.Fatal(err)};c.Close()
    if _,err=d.DialContext(context.Background(),"tcp",target);err==nil{t.Fatal("静默替换了原来的会话")}
}
