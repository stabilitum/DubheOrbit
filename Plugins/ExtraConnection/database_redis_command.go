package main

import (
    "encoding/base64"
    "encoding/json"
    "io"
    "strings"
    "unicode/utf8"

    "github.com/gomodule/redigo/redis"
)

// 每条命令只读取一个键。允许的响应是标量或有明确字节上限的片段。
func redisKeyCommand(c redis.Conn, payload string) (any, error) {
    var q struct {
        Command string `json:"command"`
        Key *string `json:"key"`
        Start *int64 `json:"start"`
        Length *int64 `json:"length"`
    }
    d := json.NewDecoder(strings.NewReader(payload))
    d.DisallowUnknownFields()
    if len(payload) > 8192 || d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF || q.Key == nil || len(*q.Key) > 1024 { return nil, invalid }
    if q.Command == "GETRANGE" {
        if q.Start == nil || q.Length == nil || *q.Start < 0 || *q.Start >= 512<<20 || *q.Length < 1 || *q.Length > 8192 { return nil, invalid }
        data, err := redis.Bytes(c.Do("GETRANGE", *q.Key, *q.Start, *q.Start + *q.Length - 1))
        if err != nil { return nil, err }
        if !utf8.Valid(data) { return map[string]any{"format":"base64", "value":base64.StdEncoding.EncodeToString(data)}, nil }
        return map[string]any{"format":"text", "value":string(data)}, nil
    }
    if q.Start != nil || q.Length != nil { return nil, invalid }
    switch q.Command {
    case "TYPE":
        v, err := redis.String(c.Do("TYPE", *q.Key))
        return map[string]any{"value":v}, err
    case "TTL", "PTTL", "EXISTS", "STRLEN", "HLEN", "LLEN", "SCARD", "ZCARD":
        v, err := redis.Int64(c.Do(q.Command, *q.Key))
        return map[string]any{"value":v}, err
    default:
        return nil, invalid
    }
}
