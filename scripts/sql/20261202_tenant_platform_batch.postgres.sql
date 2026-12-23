-- 批量变更限定在可信事务的租户中。任一项不可变更时撤销整条语句。
CREATE OR REPLACE FUNCTION api.batch_device_platforms(p_names text[], p_action text, p_description text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE realm uuid := data.session_tenant(); affected integer;
BEGIN
  IF realm IS NULL THEN RAISE EXCEPTION '需要租户身份' USING ERRCODE='42501'; END IF;
  IF cardinality(p_names) IS NULL OR cardinality(p_names) NOT BETWEEN 1 AND 100
    OR array_ndims(p_names) <> 1 OR (SELECT count(DISTINCT n) FROM unnest(p_names) n) <> cardinality(p_names)
    OR EXISTS (SELECT FROM unnest(p_names) n WHERE n <> btrim(n) OR octet_length(n) NOT BETWEEN 1 AND 64 OR n ~ '[[:cntrl:]]')
    OR p_action IS NULL OR p_action NOT IN ('describe','delete')
    OR (p_action='delete' AND p_description IS NOT NULL)
    OR (p_action='describe' AND (p_description IS NULL OR btrim(p_description)='' OR length(p_description)>1000)) THEN
    RAISE EXCEPTION '批量变更参数无效' USING ERRCODE='22023';
  END IF;
  IF p_action='delete' AND p_names && ARRAY['Windows','Linux'] THEN
    RAISE EXCEPTION '不能删除内置选型' USING ERRCODE='23514';
  END IF;
  -- 先按稳定顺序锁定全部目标，避免交叉选择时互相等待。
  PERFORM 1 FROM data.device_platforms WHERE tenant_id=realm AND name=ANY(p_names) ORDER BY name FOR UPDATE;
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected <> cardinality(p_names) THEN RAISE EXCEPTION '选型不存在或不可见' USING ERRCODE='P0002'; END IF;
  IF p_action='describe' THEN
    UPDATE data.device_platforms SET defaults=jsonb_set(defaults,'{description}',to_jsonb(p_description)) WHERE tenant_id=realm AND name=ANY(p_names);
  ELSE
    DELETE FROM data.device_platforms WHERE tenant_id=realm AND name=ANY(p_names);
  END IF;
  RETURN affected;
END; $$;
REVOKE ALL ON FUNCTION api.batch_device_platforms(text[],text,text) FROM PUBLIC;
