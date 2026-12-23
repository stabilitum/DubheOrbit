package main

import (
    "context"
    "database/sql/driver"
    "errors"
    "testing"
)

type dialCounter struct { driver.Connector; calls int }
func (c *dialCounter) Connect(context.Context)(driver.Conn,error){c.calls++;return nil,driver.ErrBadConn}

func TestWorkspaceCannotReplaceLostConnection(t *testing.T){
    underlying:=new(dialCounter)
    c:=singleSessionConnector{Connector:underlying}
    if _,err:=c.Connect(context.Background());!errors.Is(err,driver.ErrBadConn){t.Fatal(err)}
    if _,err:=c.Connect(context.Background());err==nil || errors.Is(err,driver.ErrBadConn) || underlying.calls!=1{t.Fatal("标签在原连接失效后仍然可以更换连接")}
}
