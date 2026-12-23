WITH actions AS MATERIALIZED (SELECT * FROM data.editable_department_users WHERE id=$1),
contacts AS MATERIALIZED (SELECT * FROM data.editable_user_contacts WHERE id=$1)
SELECT jsonb_build_object('id',u.id,'username',u.username,'defaultScope',u.default_scope,'nickname',coalesce(u.nickname,''),'status',u.status,
    'canChangeScope',EXISTS(SELECT FROM data.scope_editable_users e WHERE (e.tenant_id,e.id)=(u.tenant_id,u.id)),
    'createdAt',u.created_at,'editable',EXISTS(SELECT FROM contacts c WHERE c.id=u.id),'canChangeStatus',EXISTS(SELECT FROM actions d WHERE (d.tenant_id,d.id)=(u.tenant_id,u.id)
      AND d.api_code='PATCH:/api/v1/usage/users/{id}/status'),'roleAssignment',(SELECT jsonb_build_object('groupId',m.group_id,'roles',coalesce((SELECT jsonb_agg(jsonb_build_object('id',r.id,'name',r.name,'kind','role') ORDER BY r.name,r.id)
     FROM data.iam_user_role_bindings b JOIN data.iam_roles r ON (r.tenant_id,r.id)=(b.tenant_id,b.role_id)
     WHERE (b.tenant_id,b.user_id,b.group_id)=(m.tenant_id,m.user_id,m.group_id)),'[]'))
     FROM data.iam_user_group_members m JOIN data.user_creation_groups g ON (g.tenant_id,g.id)=(m.tenant_id,m.group_id)
     WHERE m.tenant_id=u.tenant_id AND m.user_id=u.id AND m.primary_group AND EXISTS(SELECT FROM contacts c WHERE (c.tenant_id,c.id)=(u.tenant_id,u.id))
     AND NOT EXISTS(SELECT FROM data.iam_user_role_bindings b WHERE (b.tenant_id,b.user_id,b.group_id)=(m.tenant_id,m.user_id,m.group_id)
      AND NOT EXISTS(SELECT FROM data.user_creation_roles a WHERE (a.tenant_id,a.id,a.group_id)=(b.tenant_id,b.role_id,b.group_id)))),
    'canDelete',EXISTS(SELECT FROM actions d WHERE (d.tenant_id,d.id)=(u.tenant_id,u.id) AND d.api_code='DELETE:/api/v1/usage/users/{id}'),
    'canResetPassword',EXISTS(SELECT FROM actions d WHERE (d.tenant_id,d.id)=(u.tenant_id,u.id) AND d.api_code='POST:/api/v1/usage/users/{id}/reset-password'),'groups',array_agg(v.group_name ORDER BY v.primary_group DESC,v.group_name,v.group_id))
FROM data.visible_user_memberships v JOIN data.iam_users u ON (u.tenant_id,u.id)=(v.tenant_id,v.id)
WHERE v.can_read_detail AND v.id=$1
GROUP BY u.id
