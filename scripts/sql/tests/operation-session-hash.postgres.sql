-- 主会话摘要由 RDaemon 生成；任何合法首字符均须保持会话绑定和一次性消费语义。
BEGIN;
DO $$
DECLARE first_char text; sid text; wrong_sid text := repeat('B',43);
    scope text := 'platform.tenant.review:' || gen_random_uuid()::text || ':approve';
BEGIN
    FOREACH first_char IN ARRAY ARRAY['A','-','_'] LOOP
        sid := first_char || repeat('A',42);
        PERFORM api.create_op_token('op-contract',sid,'test-digest',20,scope,'dialog');
        IF api.consume_op_token(wrong_sid,'test-digest',scope,10)
            OR api.consume_op_token(sid,'test-digest',replace(scope,':approve',':reject'),10) THEN
            RAISE EXCEPTION '操作票据未绑定原会话和用途';
        END IF;
        IF NOT api.consume_op_token(sid,'test-digest',scope,10) THEN RAISE EXCEPTION '合法会话无法消费票据'; END IF;
        IF api.consume_op_token(sid,'test-digest',scope,10) THEN RAISE EXCEPTION '票据可重复消费'; END IF;
    END LOOP;
    FOREACH sid IN ARRAY ARRAY[NULL::text,'',repeat('A',42),repeat('A',44),'+' || repeat('A',42)] LOOP
        BEGIN
            PERFORM api.create_op_token('op-invalid',sid,'test-digest',20,scope,'dialog');
            RAISE EXCEPTION '非法会话摘要被接受';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
    END LOOP;
    -- 精确绑定长录像 ID、单个事件和序号；不能按前 128 字节比较。
    sid := repeat('A',43);
    scope := 'remote.recording.audit.download:' || repeat('r',120) || ':' || gen_random_uuid()::text || ':10';
    IF octet_length(scope)<>192 THEN RAISE EXCEPTION '边界用例长度错误'; END IF;
    PERFORM api.create_op_token('op-long',sid,'long-digest',20,scope,'dialog');
    IF api.consume_op_token(sid,'long-digest',left(scope,191)||'1',10) THEN RAISE EXCEPTION '长用途末位未绑定'; END IF;
    BEGIN
        PERFORM api.consume_op_token(sid,'long-digest',scope||'0',10);
        RAISE EXCEPTION '消费接受了超长用途';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
    IF NOT api.consume_op_token(sid,'long-digest',scope,10) THEN RAISE EXCEPTION '合法长用途无法消费'; END IF;
    BEGIN
        PERFORM api.create_op_token('op-long',sid,'long-digest',20,scope||'0','dialog');
        RAISE EXCEPTION '签发接受了超长用途';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END $$;
ROLLBACK;
