package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
)

// 一个控制连接独占一个 Agent。数据库凭据只传给首次 open_session；后续请求不能覆盖连接参数。
type databaseOperation struct {
	ID int `json:"id"`
	Action string `json:"action"`
	SQL string `json:"sql,omitempty"`
	Schema string `json:"schema,omitempty"`
	Table string `json:"table,omitempty"`
	Payload string `json:"payload,omitempty"`
 Cursor string `json:"cursor,omitempty"`
	Offset int `json:"offset,omitempty"`
	PageSize int `json:"pageSize"`
	Timeout int `json:"timeout"`
	MaxRows int `json:"maxRows"`
}

func (q databaseOperation) rpc(protocol string) (string, map[string]any, error) {
	if !databaseActions[protocol][q.Action] { return "", nil, invalid }
	engine := databaseEngines[protocol].Agent
	params := map[string]any{"agentSessionId":"tab"}
	if q.ID < 2 || q.PageSize < 1 || q.PageSize > 500 || q.MaxRows < q.PageSize || q.MaxRows > 10000 || q.Timeout < 1 || q.Timeout > 120 || len(q.Schema)>512 || len(q.Table)>512 || q.Offset<0 || q.Offset>100000 { return "", nil, invalid }
	if engine=="redis" {
        if q.SQL!="" || q.Schema!="" || q.Table!="" || len(q.Payload)>48<<10 || len(q.Cursor)>128 {return "",nil,invalid}
        switch q.Action {
        case "keys", "value", "createkey", "keycommand": params["payload"],params["cursor"],params["pageSize"],params["maxRows"]=q.Payload,q.Cursor,q.PageSize,q.MaxRows; return q.Action,params,nil
        default: return "",nil,invalid
        }
    }
    if engine=="mongo" {
        if q.SQL!="" || q.Cursor!="" || len(q.Payload)>48<<10 { return "",nil,invalid }
        if q.Action!="databases" { if q.Schema=="" { return "",nil,invalid }; params["database"]=q.Schema }
        switch q.Action {
        case "databases": return "list_databases",params,nil
        case "collections": return "list_collections",params,nil
        case "documents", "insert", "replace":
            var object map[string]json.RawMessage
            if q.Table=="" || json.Unmarshal([]byte(q.Payload),&object)!=nil || object==nil {return "",nil,invalid}; params["collection"]=q.Table
            if q.Action=="replace" {
                if len(object) != 2 { return "", nil, invalid }
                for _, field := range []string{"original", "replacement"} {
                    var text string
                    var document map[string]json.RawMessage
                    if json.Unmarshal(object[field], &text) != nil || json.Unmarshal([]byte(text), &document) != nil || document["_id"] == nil { return "", nil, invalid }
                    params[field] = text
                }
                return "adms_mongo_replace", params, nil
            }
            if q.Action=="insert" {params["doc_json"]=q.Payload;return "insert_document",params,nil}
            if q.Offset>=q.MaxRows {return "",nil,invalid}; params["skip"]=q.Offset; params["limit"]=min(q.PageSize,q.MaxRows-q.Offset); params["timeout"]=q.Timeout;params["filter"]=q.Payload;return "adms_mongo_documents",params,nil
        default: return "",nil,invalid
        }
    }
    switch q.Action {
    case "grid", "update", "design", "apply":
        if q.Schema=="" || q.Table=="" || q.SQL!="" || q.Cursor!="" || len(q.Payload)>48<<10 || q.Offset>=q.MaxRows {return "",nil,invalid}
        var data map[string]json.RawMessage
        if json.Unmarshal([]byte(q.Payload),&data)!=nil || data==nil {return "",nil,invalid}
        params["schema"],params["table"],params["data"]=q.Schema,q.Table,data
        params["pageSize"],params["maxRows"],params["timeout"],params["offset"]=q.PageSize,q.MaxRows,q.Timeout,q.Offset
        switch protocol {
        case "db:postgres": return "adms_"+q.Action,params,nil
        case "db:mysql", "db:mariadb": return "adms_mysql_"+q.Action,params,nil
        default: return "",nil,invalid
        }
    }
    if q.Payload!="" {return "",nil,invalid}
    switch q.Action {
	case "schemas": return "list_schemas", params, nil
	case "tables":
        // limit=0 在部分 DBX 驱动中代表不限量。达到上限时由会话直接返回空页。
        if q.Offset >= q.MaxRows {return "", nil, nil}
        params["schema"], params["limit"], params["offset"] = q.Schema, min(q.PageSize, q.MaxRows-q.Offset), q.Offset
        return "list_tables", params, nil
	case "columns": if q.Table=="" { return "",nil,invalid }; params["schema"],params["table"],params["exact_identity"]=q.Schema,q.Table,true; return "get_columns", params,nil
	case "query": if q.SQL=="" || len(q.SQL)>48<<10 { return "",nil,invalid }; params["sql"],params["timeoutSecs"],params["deferLobs"],params["maxRows"],params["pageSize"]=q.SQL,q.Timeout,true,q.MaxRows,q.PageSize; return "execute_query_page", params,nil
	case "next", "release": if q.Cursor=="" || len(q.Cursor)>128 { return "",nil,invalid }; params["sessionId"],params["pageSize"]=q.Cursor,q.PageSize; if q.Action=="release" { return "close_query_session",params,nil }; return "fetch_query_page",params,nil
	case "begin": return "begin_manual_transaction",params,nil
	case "commit": return "commit_manual_transaction",params,nil
	case "rollback": return "rollback_manual_transaction",params,nil
	case "cancel": return "cancel_session",params,nil
	default: return "",nil,invalid
	}
}

func databaseLines(ctx context.Context, input io.Reader, limit int) <-chan []byte {
	lines:=make(chan []byte)
	go func(){
		defer close(lines)
		s:=bufio.NewScanner(input); s.Buffer(make([]byte,4096),limit)
		for s.Scan(){ select { case lines<-bytes.Clone(s.Bytes()): case <-ctx.Done(): return } }
	}()
	return lines
}

func databaseWorkspace(parent context.Context, p plan, input io.Reader, output io.Writer) error {
	if !validDatabasePlan(p,"database_open") { return invalid }

	ctx,cancel:=context.WithCancel(parent); defer cancel()
	cmd,err:=databaseCommand(ctx,p.Protocol);if err!=nil{return invalid}; clean,err:=pinAgentHost(cmd,p);if err!=nil{return invalid};defer clean(); cmd.Env=[]string{"LANG=C.UTF-8"}
	stdin,err:=cmd.StdinPipe(); if err!=nil {return invalid}; defer stdin.Close()
	stdout,err:=cmd.StdoutPipe(); if err!=nil {return invalid}
	if cmd.Start()!=nil {return invalid}; defer func(){cancel(); cmd.Wait()}()
	replies:=databaseLines(ctx,stdout,4<<20); requests:=databaseLines(ctx,input,128<<10)
	out:=json.NewEncoder(output); agent:=json.NewEncoder(stdin)
	send:=func(id int, method string, params map[string]any) error {return agent.Encode(map[string]any{"jsonrpc":"2.0","id":id,"method":method,"params":params})}
	deadline:=time.NewTimer(10*time.Second); defer deadline.Stop()
	select {case line:=<-replies: var ready struct{Ready bool}; if json.Unmarshal(line,&ready)!=nil || !ready.Ready {return invalid}; case <-ctx.Done(): return invalid; case <-deadline.C: return invalid}
	openParams:=connectionParams(p); openParams["agentSessionId"]="tab"
 if send(1,"open_session",openParams)!=nil { return invalid }
	select {case line:=<-replies: var r struct{ID int; Result reply}; if json.Unmarshal(line,&r)!=nil || r.ID!=1 || !r.Result.OK {return invalid}; case <-ctx.Done(): return invalid; case <-deadline.C: return invalid}
	if out.Encode(reply{OK:true})!=nil {return invalid}
	// 同一时间只接受一个普通操作和一个取消操作；关闭 IPC 会终止 Agent 和数据库连接。
	pending:=map[int]string{}
 cursor:=""
	for { select {
	case <-ctx.Done(): return invalid
	case line,ok:=<-requests:
		if !ok {return nil}; var q databaseOperation; d:=json.NewDecoder(bytes.NewReader(line)); d.DisallowUnknownFields(); if d.Decode(&q)!=nil || d.Decode(&struct{}{})!=io.EOF {return invalid}
		method,params,e:=q.rpc(p.Protocol); if e!=nil {return invalid}; control:=q.Action=="cancel"; for id,action:=range pending {if id==q.ID || (action=="cancel")==control {return invalid}}
		if ((q.Action=="next" || q.Action=="release") && q.Cursor!=cursor) || (cursor!="" && (q.Action=="query" || q.Action=="begin" || q.Action=="commit" || q.Action=="rollback" || q.Action=="update" || q.Action=="apply" || q.Action=="grid")) {
            if out.Encode(map[string]any{"id":q.ID,"ok":false})!=nil {return invalid}; continue
        }
        if method=="" {
            if out.Encode(map[string]any{"id":q.ID,"ok":true,"result":[]any{}})!=nil {return invalid}; continue
        }
        if databaseEngines[p.Protocol].Agent=="jdbc" {delete(params,"exact_identity")}
        pending[q.ID]=q.Action; if send(q.ID,method,params)!=nil {return invalid}
	case line,ok:=<-replies:
		if !ok {return invalid}; var r struct{ID int; Result json.RawMessage; Error json.RawMessage}; if json.Unmarshal(line,&r)!=nil {return invalid}; action,ok:=pending[r.ID]; if !ok {return invalid}; delete(pending,r.ID)
        if r.Error==nil {
            switch action {
            case "query","next":
                var page struct { Cursor string `json:"session_id"`; More bool `json:"has_more"` }
                if json.Unmarshal(r.Result,&page)!=nil || (page.More && (page.Cursor=="" || len(page.Cursor)>128)) {return invalid}
                cursor=""; if page.More {cursor=page.Cursor}
            case "release": cursor=""
            }
        }
		if out.Encode(map[string]any{"id":r.ID,"ok":r.Error==nil,"result":r.Result})!=nil {return invalid}
	} }
}
