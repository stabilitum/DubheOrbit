package main

import (
	"bufio"
	"context"
	"encoding/json"
 "embed"
 "strings"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

var serviceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.$-]{1,128}$`)

//go:embed dbx/engines.json dbx/catalog.json
var driverFiles embed.FS

type engineSpec struct {
 Family string
 MainClass string
 Agent string
 SHA256 string
 Size int64
 Artifact string
 Profiles []string
}
var databaseEngines = func() map[string]engineSpec {
 raw, err := driverFiles.ReadFile("dbx/engines.json"); if err != nil { panic(err) }
 var families map[string]engineSpec
 if err := json.Unmarshal(raw,&families); err != nil { panic(err) }
 engines:=make(map[string]engineSpec)
 for family,spec:=range families {spec.Family=family; for _, profile:=range spec.Profiles { engines["db:"+profile]=spec }}
 return engines
}()

// 从与 Web、RDaemon 相同的生成目录读取能力，未知预设或操作一律拒绝。
var databaseActions = func() map[string]map[string]bool {
	raw, err := driverFiles.ReadFile("dbx/catalog.json"); if err != nil { panic(err) }
	var catalog struct { Profiles []struct { ID string; Operations []string } }
	if err := json.Unmarshal(raw, &catalog); err != nil { panic(err) }
	result := make(map[string]map[string]bool)
	for _, profile := range catalog.Profiles {
		ops := make(map[string]bool)
		for _, action := range profile.Operations { ops[action] = true }
		result["db:"+profile.ID] = ops
	}
	return result
}()

func builtInDatabaseAgent(agent string) bool { return agent=="redis" }

func databaseCommand(ctx context.Context, protocol string) (*exec.Cmd,error) {
 spec,ok:=databaseEngines[protocol]; if !ok {return nil,invalid}
 exe,err:=os.Executable();if err!=nil{return nil,err};bin:=filepath.Dir(exe)
 if builtInDatabaseAgent(spec.Agent) {return exec.CommandContext(ctx,exe,"--"+spec.Agent+"-agent"),nil}
 if spec.Agent=="oracle" {return exec.CommandContext(ctx,filepath.Join(bin,"dbx-"+spec.Agent)),nil}
 if spec.Agent!="jdbc" && spec.Agent!="mongo" {return nil,invalid}
 base:=filepath.Join(bin,"..","jdbc"); cp:=strings.Join([]string{filepath.Join(base,"classes"),filepath.Join(base,"lib","*"),filepath.Join(base,"drivers",spec.Artifact)}, string(os.PathListSeparator))
 mainArgs:=[]string{"adms.WorkspaceAgent",spec.Family}; if spec.Agent=="mongo" { cp=strings.Join([]string{filepath.Join(base,"classes"),filepath.Join(base,"lib","*"),filepath.Join(base,"mongo","*")},string(os.PathListSeparator)); mainArgs=[]string{"com.dbx.agent.mongodb.MongoAgent"} }
 args:=[]string{"-Xms16m","-Xmx96m","-XX:+UseSerialGC","-XX:ActiveProcessorCount=2","-XX:+DisableAttachMechanism","-XX:-UsePerfData","-cp",cp}; return exec.CommandContext(ctx,filepath.Join(base,"runtime","bin","java"),append(args,mainArgs...)...),nil
}

// JVM 只从此标签的 hosts 文件解析登记域名，使证书名称与已批准的目标 IP 同时生效。
func pinAgentHost(cmd *exec.Cmd, p plan) (func(),error) {
    if p.ServerName=="" || databaseEngines[p.Protocol].Agent=="oracle" || builtInDatabaseAgent(databaseEngines[p.Protocol].Agent) {return func(){},nil}
    file,err:=os.CreateTemp("","adms-dbx-hosts-*");if err!=nil{return nil,err}
    clean:=func(){os.Remove(file.Name())};_,err=file.WriteString(p.IP+" "+p.ServerName+"\n");closeErr:=file.Close();if err!=nil || closeErr!=nil {clean();return nil,invalid}
    cmd.Args=append([]string{cmd.Args[0],"-Djdk.net.hosts.file="+file.Name()},cmd.Args[1:]...);return clean,nil
}

var registeredHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
var snowflakeHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.snowflakecomputing\.com$`)
func connectionParams(p plan) map[string]any {
 host:=p.IP
 if p.ServerName!="" && !builtInDatabaseAgent(databaseEngines[p.Protocol].Agent) {host=p.ServerName}
 if (databaseEngines[p.Protocol].Agent=="jdbc") && strings.Contains(host,":") { host="["+host+"]" }
 database := p.Database
 if database == "" && p.Protocol == "db:postgres" {
     database = "postgres"
 }
 params:=map[string]any{"host":host,"port":p.Port,"database":database,"username":p.Username,"password":p.Password}
 if builtInDatabaseAgent(databaseEngines[p.Protocol].Agent) {params["serverName"]=p.ServerName}
 if p.Protocol=="db:oracle" {params["adms_workspace"]=true; params["adms_pinned_ip"]=p.IP; params["url_params"]="SSL=true&SSL+VERIFY=true"}
 if p.Protocol=="db:snowflake" {params["host"]=p.ServerName; extra:=""; for _,pair:=range [][2]string{{"account",p.Account},{"warehouse",p.Warehouse},{"schema",p.Schema}} {if pair[1]!="" {extra+="&"+pair[0]+"="+pair[1]}};params["url_params"]=extra}
 if databaseEngines[p.Protocol].Agent=="mongo" {params["ssl"]=true; params["connect_timeout_secs"]=10; if p.AuthSource!="" {params["url_params"]="authSource="+p.AuthSource}; if p.Database=="" {params["database"]="admin"}}; return params
}

func validDatabasePlan(p plan, action string) bool {
	spec, ok := databaseEngines[p.Protocol]
 if p.ServerName!="" && (len(p.ServerName)>253 || !registeredHostname.MatchString(p.ServerName) || (spec.Agent!="oracle" && spec.Agent!="jdbc" && spec.Agent!="mongo" && !builtInDatabaseAgent(spec.Agent))) {return false}
 if p.Protocol=="db:snowflake" {if !snowflakeHost.MatchString(p.ServerName) || len(p.ServerName)>253 || (p.Account!="" && p.Account!=strings.SplitN(p.ServerName,".",2)[0]) {return false};for _,s:=range []string{p.Schema,p.Warehouse,p.Account} {if s!="" && !serviceNamePattern.MatchString(s){return false}}} else if p.Warehouse!="" || p.Account!="" || p.Schema!="" {return false}
 databaseOK:=serviceNamePattern.MatchString(p.Database)
 return ok && (p.AuthSource=="" || (databaseEngines[p.Protocol].Agent=="mongo" && serviceNamePattern.MatchString(p.AuthSource))) && p.Action == action && (databaseOK || (p.Database == "" && p.Protocol != "db:oracle")) && p.Username != "" && p.Password != "" && p == (plan{Action: action, Protocol: p.Protocol, IP: p.IP, Port: p.Port, Username: p.Username, Password: p.Password, Database: p.Database, AuthSource:p.AuthSource, ServerName:p.ServerName,Warehouse:p.Warehouse,Schema:p.Schema,Account:p.Account})
}

// 只接收控制面解析和授权后的计划；不接受客户端指定驱动路径、连接串或 Agent 方法。
func databaseProbe(parent context.Context, p plan, output io.Writer) error {
	if !validDatabasePlan(p, "database_test") {
		return invalid
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	cmd,err := databaseCommand(ctx,p.Protocol); if err!=nil {return invalid}
	clean,err:=pinAgentHost(cmd,p);if err!=nil{return invalid};defer clean()
	cmd.Env = []string{"LANG=C.UTF-8"}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return invalid
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return invalid
	}
	if err = cmd.Start(); err != nil {
		return invalid
	}
	defer func() { stdin.Close(); cancel(); cmd.Wait() }()
	lines := bufio.NewScanner(io.LimitReader(stdout, 64<<10))
	var hello struct{ Ready bool }
	if !lines.Scan() || json.Unmarshal(lines.Bytes(), &hello) != nil || !hello.Ready {
		return invalid
	}
	params := connectionParams(p)
	method:="test_connection"; if databaseEngines[p.Protocol].Agent=="mongo" { method="open_session";params["agentSessionId"]="probe" }
	if json.NewEncoder(stdin).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) != nil {
		return invalid
	}
	var response struct {
		ID int
		Result reply
		Error json.RawMessage
	}
	if !lines.Scan() || json.Unmarshal(lines.Bytes(), &response) != nil || response.ID != 1 || response.Error != nil || !response.Result.OK {
		return invalid
	}
	return json.NewEncoder(output).Encode(reply{OK: true})
}
