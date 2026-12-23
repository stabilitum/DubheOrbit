SELECT jsonb_build_object('id', p.id, 'name', p.name, 'code', p.code, 'revision', p.revision::text, 'features', COALESCE((
    SELECT jsonb_agg(jsonb_build_object('key', f.feature_key, 'name', f.name, 'module', f.module_code)
                     ORDER BY f.module_code, f.sort_order, f.feature_key)
    FROM data.tenant_package_features g JOIN data.iam_feature_catalog f USING (feature_key)
    WHERE g.package_id = p.id
), '[]'::jsonb)) FROM data.tenant_packages p WHERE p.id = $1
