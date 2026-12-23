use super::*;
use crate::security::audit_context::{AuditContext, scope};
use uuid::Uuid;

const TENANT_A: &str = "b329286c-c87b-4858-b093-51471d539621";
const TENANT_B: &str = "d33ca3d6-b541-4627-bb4f-eb84e382a3ec";
const SNAPSHOT: &str = concat!(
    "SELECT pg_backend_pid(), nullif(current_setting('adms.actor_id',true),''), ",
    "nullif(current_setting('adms.request_id',true),''), data.session_tenant(), ",
    "ARRAY(SELECT name::text FROM data.device_groups WHERE NOT is_default ORDER BY name COLLATE \"C\")"
);
type Snapshot = (
    i32,
    Option<String>,
    Option<String>,
    Option<Uuid>,
    Vec<String>,
);

#[tokio::test]
#[ignore = "由 verify:tenant-boundaries 使用作业独占的 PostgreSQL 集群执行"]
async fn reused_connection_clears_realm() {
    let socket = std::env::var("ADMS_TEST_PG_SOCKET").expect("需要临时数据库的 Unix socket");
    let options = PgConnectOptions::new()
        .socket(socket)
        .port(5432)
        .database("postgres")
        .username("pool_fixture_reader")
        .ssl_mode(PgSslMode::Disable);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("连接测试库");
    let store = DatabaseStore::from_pool(pool);
    let pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(store.pool())
        .await
        .unwrap();
    for (i, (tenant, marker)) in [(TENANT_A, "甲"), (TENANT_B, "乙"), (TENANT_A, "甲")]
        .into_iter()
        .enumerate()
    {
        let realm = Uuid::parse_str(tenant).unwrap();
        let actor = format!("actor-{i}");
        let request = format!("request-{i}");
        let context = AuditContext {
            actor_id: actor.clone(),
            request_id: Some(request.clone()),
            tenant_id: Some(realm),
            platform_scope: false,
        };
        scope(context, async {
            let mut tx = store.begin().await.unwrap();
            let snapshot: Snapshot = sqlx::query_as(SNAPSHOT).fetch_one(&mut *tx).await.unwrap();
            assert_eq!(
                snapshot,
                (
                    pid,
                    Some(actor),
                    Some(request),
                    Some(realm),
                    vec![marker.to_owned()]
                )
            );
            match i {
                0 => tx.commit().await.unwrap(),
                1 => tx.rollback().await.unwrap(),
                _ => drop(tx),
            }
        })
        .await;
        // 直接借回同一连接，确保清理不是下一次 begin() 覆盖旧身份造成的假象。
        let cleared: Snapshot = sqlx::query_as(SNAPSHOT)
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(cleared, (pid, None, None, None, vec![]));
    }
    let mut background = store.begin().await.unwrap();
    let empty: Snapshot = sqlx::query_as(SNAPSHOT)
        .fetch_one(&mut *background)
        .await
        .unwrap();
    assert_eq!(empty, (pid, None, None, None, vec![]));
    background.commit().await.unwrap();
}
