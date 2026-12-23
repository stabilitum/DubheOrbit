-- 名册分页和授权在同一快照内完成，只计算本页可见客户的启用账号数。
CREATE OR REPLACE FUNCTION api.operator_customer_directory(p_query text,p_enabled boolean,p_limit integer,p_offset bigint)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    WITH page AS MATERIALIZED (
        SELECT data.operator_customer_page('feature.system.customer-operations.view','GET:/api/v1/tenant/customers',NULL,p_query,p_enabled,p_limit,p_offset) AS payload
    )
    SELECT jsonb_set(payload,'{list}',coalesce((
        SELECT jsonb_agg(item || jsonb_build_object('activeAccountCount',(
            SELECT count(*) FROM data.iam_users u WHERE u.tenant_id=c.id AND u.status
        )) ORDER BY position)
        FROM jsonb_array_elements(payload->'list') WITH ORDINALITY AS rows(item,position)
        JOIN data.tenants c ON c.code=item->>'code'
    ),'[]'::jsonb)) FROM page;
$$;
