package com.dbx.agent;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.util.*;

/** 仅在 ADMS 的 PostgreSQL 专用连接中调用；标识符引用、主键发现和值绑定均在同一会话内完成。 */
final class PostgresGrid {
    private static final Set<String> TYPES = Set.of("text", "integer", "bigint", "boolean", "date", "uuid");
    private static String ident(String s) {
        if (s == null || s.isEmpty() || s.indexOf('\0') >= 0 || s.getBytes(StandardCharsets.UTF_8).length > 63) throw new IllegalArgumentException();
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }
    static Object handle(Connection c, String method, JsonObject p) throws Exception {
        if (!c.getMetaData().getDatabaseProductName().equals("PostgreSQL")) throw new UnsupportedOperationException();
        String schema = p.get("schema").getAsString(), table = p.get("table").getAsString();
        String target = ident(schema) + "." + ident(table);
        JsonObject data = p.getAsJsonObject("data");
        if (method.equals("adms_design") || method.equals("adms_apply")) {
            String type = data.get("type").getAsString();
            if (!TYPES.contains(type)) throw new IllegalArgumentException();
            String sql = "ALTER TABLE ONLY " + target + " ADD COLUMN " + ident(data.get("column").getAsString()) + " " + type;
            if (method.equals("adms_apply")) {
                if (!sql.equals(data.get("preview").getAsString())) throw new IllegalArgumentException();
                try (Statement s = c.createStatement()) { s.setQueryTimeout(p.get("timeout").getAsInt()); s.executeUpdate(sql); }
            }
            return Map.of("sql", sql);
        }
        // 原生 SQL 的 BEGIN 不会更新 JDBC 的 autoCommit 标记；此时不能替用户提交事务。
        var state = c.unwrap(org.postgresql.core.BaseConnection.class).getTransactionState();
        if (state == org.postgresql.core.TransactionState.FAILED) throw new SQLException("请先回滚失败的事务");
        boolean own = c.getAutoCommit() && state == org.postgresql.core.TransactionState.IDLE;
        if (own) c.setAutoCommit(false);
        String save = "adms_grid_" + UUID.randomUUID().toString().replace("-", "");
        boolean saved = false;
        try {
            if (!own) {
                try (Statement st = c.createStatement()) { st.execute("SAVEPOINT " + save); }
                saved = true;
            }
            int timeout = p.get("timeout").getAsInt();
            // 防止主键或列在检查与 UPDATE 之间被并发 DDL 改掉。失败只回滚本次编辑。
            try (Statement lock = c.createStatement()) {
                lock.setQueryTimeout(timeout);
                lock.execute("LOCK TABLE ONLY " + target + (method.equals("adms_update") ? " IN ROW EXCLUSIVE MODE" : " IN ACCESS SHARE MODE"));
            }
            List<String> names = new ArrayList<>(), keys = new ArrayList<>(), writable = new ArrayList<>();
            String metadata = "SELECT a.attname, EXISTS(SELECT FROM pg_catalog.pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(att,pos) WHERE i.indrelid=r.oid AND i.indisprimary AND k.pos<=i.indnkeyatts AND k.att=a.attnum), a.attgenerated='' AND t.typname IN ('text','varchar','int2','int4','int8','bool','date','uuid','numeric') FROM pg_catalog.pg_class r JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid=r.oid JOIN pg_catalog.pg_type t ON t.oid=a.atttypid WHERE n.nspname=? AND r.relname=? AND r.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum";
            try (PreparedStatement st = c.prepareStatement(metadata)) {
                st.setString(1, schema); st.setString(2, table); st.setQueryTimeout(timeout);
                try (ResultSet rs = st.executeQuery()) { while (rs.next()) {
                    String name = rs.getString(1); names.add(name);
                    if (rs.getBoolean(2)) keys.add(name); else if (rs.getBoolean(3)) writable.add(name);
                } }
            }
            if (names.isEmpty() || names.size()>80) throw new IllegalArgumentException();
            Object result;
            if (method.equals("adms_grid")) {
                List<List<String>> rows = new ArrayList<>();
                String projection = String.join(",", names.stream().map(n -> "left(" + ident(n) + "::text,1025)").toList());
                String order = keys.isEmpty() ? "" : " ORDER BY " + String.join(",", keys.stream().map(PostgresGrid::ident).toList());
                // 限制一页展示的总单元格数，以便包含四字节字符或 JSON 转义的宽表也能通过 IPC。
                int offset = p.get("offset").getAsInt(), maximum = p.get("maxRows").getAsInt();
                int limit = Math.min(Math.min(20, 120 / names.size()), Math.min(p.get("pageSize").getAsInt(), maximum-offset));
                boolean more;
                if (limit<1) throw new IllegalArgumentException();
                try (PreparedStatement st = c.prepareStatement("SELECT " + projection + " FROM ONLY " + target + order + " LIMIT ? OFFSET ?")) {
                    st.setInt(1, limit + 1); st.setInt(2, offset); st.setQueryTimeout(timeout);
                    try (ResultSet rs = st.executeQuery()) { while (rows.size() < limit && rs.next()) { List<String> row = new ArrayList<>(); for (int i=0; i<names.size(); i++) row.add(rs.getString(i+1)); rows.add(row); } more = offset + rows.size() < maximum && rs.next(); }
                }
                result = Map.of("columns",names,"keys",keys,"writable",keys.isEmpty()?List.of():writable,"rows",rows,"more",more);
            } else if (method.equals("adms_update")) {
                String col = data.get("column").getAsString(); JsonObject pk = data.getAsJsonObject("keys");
                if (keys.isEmpty() || !pk.keySet().equals(new HashSet<>(keys)) || !writable.contains(col)) throw new IllegalArgumentException();
                List<String> where = keys.stream().map(k -> ident(k) + "::text = ?").toList();
                String sql = "UPDATE ONLY " + target + " SET " + ident(col) + "=? WHERE " + String.join(" AND ",where) + " AND " + ident(col) + "::text IS NOT DISTINCT FROM ?";
                try (PreparedStatement st = c.prepareStatement(sql)) {
                    JsonElement v = data.get("value"), original = data.get("original");
                    st.setObject(1, v.isJsonNull()?null:v.getAsString(), Types.OTHER);
                    int i=2; for (String k:keys) st.setString(i++,pk.get(k).getAsString());
                    st.setString(i,original.isJsonNull()?null:original.getAsString()); st.setQueryTimeout(timeout);
                    if (st.executeUpdate()!=1) throw new SQLException("记录已变化");
                }
                result = Map.of("updated",1);
            } else throw new IllegalArgumentException();
            if (own) c.commit();
            else try (Statement st = c.createStatement()) { st.execute("RELEASE SAVEPOINT " + save); }
            return result;
        } catch (Exception e) {
            try {
                if (own) c.rollback();
                else if (saved) try (Statement st = c.createStatement()) {
                    st.execute("ROLLBACK TO SAVEPOINT " + save); st.execute("RELEASE SAVEPOINT " + save);
                }
            }
            catch (SQLException failure) { e.addSuppressed(failure); own=false; c.close(); }
            throw e;
        } finally { if (own) c.setAutoCommit(true); }
    }
}
