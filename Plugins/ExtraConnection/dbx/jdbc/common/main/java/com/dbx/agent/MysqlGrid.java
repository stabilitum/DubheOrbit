package com.dbx.agent;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.sql.*;
import java.util.*;
import org.mariadb.jdbc.util.constants.ServerStatus;

/** MySQL/MariaDB 使用服务端事务状态及元数据锁，避免 DDL 隐式提交或按过期主键更新。 */
final class MysqlGrid {
    private static final Set<String> TYPES = Set.of("text", "integer", "bigint", "boolean", "date", "varchar(255)");
    private static final Set<String> SCALARS = Set.of("char", "varchar", "tinytext", "text", "mediumtext", "longtext", "tinyint", "smallint", "mediumint", "int", "bigint", "decimal", "date");
    private static String ident(String s) {
        if (s == null || s.isEmpty() || s.length() > 64 || s.indexOf('\0') >= 0) throw new IllegalArgumentException();
        return "`" + s.replace("`", "``") + "`";
    }
    static Object handle(Connection c, String method, JsonObject p) throws SQLException {
        var driver = c.unwrap(org.mariadb.jdbc.Connection.class);
        boolean own = c.getAutoCommit() && (driver.getContext().getServerStatus() & ServerStatus.IN_TRANSACTION) == 0;
        String schema = p.get("schema").getAsString(), table = p.get("table").getAsString();
        String target = ident(schema) + "." + ident(table);
        JsonObject data = p.getAsJsonObject("data");
        int timeout = p.get("timeout").getAsInt();
        if (method.equals("adms_mysql_design") || method.equals("adms_mysql_apply")) {
            String type = data.get("type").getAsString();
            if (!TYPES.contains(type)) throw new IllegalArgumentException();
            String sql = "ALTER TABLE " + target + " ADD COLUMN " + ident(data.get("column").getAsString()) + " " + type;
            if (method.equals("adms_mysql_apply")) {
                if (!own || !sql.equals(data.get("preview").getAsString())) throw new SQLException("请先结束事务并检查 SQL 预览");
                try (Statement st = c.createStatement()) { st.setQueryTimeout(timeout); st.executeUpdate(sql); }
            }
            return Map.of("sql", sql);
        }
        if (own) c.setAutoCommit(false);
        Savepoint save = null;
        try {
            if (!own) save = c.setSavepoint();
            try (Statement st = c.createStatement()) {
                st.setQueryTimeout(timeout);
                // 先取得表级元数据锁，再读 information_schema；临时同名表没有可靠的持久表元数据。
                try (ResultSet ignored = st.executeQuery("SELECT 1 FROM " + target + " LIMIT 0")) {}
                try (ResultSet rs = st.executeQuery("SHOW CREATE TABLE " + target)) {
                    if (!rs.next() || !rs.getString(2).startsWith("CREATE TABLE ")) throw new SQLException("只支持普通表");
                }
            }
            List<String> names = new ArrayList<>(), keys = new ArrayList<>(), writable = new ArrayList<>(), fields = new ArrayList<>();
            boolean editable = true;
            String metadata = "SELECT c.COLUMN_NAME,c.DATA_TYPE,c.COLUMN_KEY,c.EXTRA,t.ENGINE FROM information_schema.COLUMNS c JOIN information_schema.TABLES t ON BINARY t.TABLE_SCHEMA=BINARY c.TABLE_SCHEMA AND BINARY t.TABLE_NAME=BINARY c.TABLE_NAME WHERE BINARY c.TABLE_SCHEMA=BINARY ? AND BINARY c.TABLE_NAME=BINARY ? AND t.TABLE_TYPE='BASE TABLE' ORDER BY c.ORDINAL_POSITION LIMIT 81";
            try (PreparedStatement st = c.prepareStatement(metadata)) {
                st.setString(1,schema); st.setString(2,table); st.setQueryTimeout(timeout);
                try (ResultSet rs = st.executeQuery()) { while (rs.next()) {
                    String n = rs.getString(1), type = rs.getString(2); boolean scalar = SCALARS.contains(type);
                    names.add(n); fields.add(scalar ? "LEFT(CAST(" + ident(n) + " AS CHAR),1025)" : "'（仅在查询中查看）'");
                    if (!"InnoDB".equalsIgnoreCase(rs.getString(5))) editable = false;
                    if ("PRI".equals(rs.getString(3))) { keys.add(n); if (!scalar) editable = false; }
                    else if (scalar && !rs.getString(4).toUpperCase(Locale.ROOT).contains("GENERATED")) writable.add(n);
                } }
            }
            if (names.isEmpty() || names.size() > 80) throw new IllegalArgumentException();
            if (!editable || keys.isEmpty()) writable.clear();
            Object result;
            if (method.equals("adms_mysql_grid")) {
                int offset = p.get("offset").getAsInt(), max = p.get("maxRows").getAsInt();
                // 即使每个字段都使用四字节字符，原始行预览也不超过约 512 KiB。
                int limit = Math.min(Math.min(20, 120 / names.size()), Math.min(p.get("pageSize").getAsInt(), max-offset));
                if (limit < 1) throw new IllegalArgumentException();
                String order = keys.isEmpty() ? "" : " ORDER BY " + String.join(",", keys.stream().map(MysqlGrid::ident).toList());
                List<List<String>> rows = new ArrayList<>(); boolean more;
                try (PreparedStatement st = c.prepareStatement("SELECT " + String.join(",",fields) + " FROM " + target + order + " LIMIT ? OFFSET ?")) {
                    st.setInt(1,limit+1); st.setInt(2,offset); st.setQueryTimeout(timeout);
                    try (ResultSet rs = st.executeQuery()) {
                        while (rows.size()<limit && rs.next()) { List<String> row = new ArrayList<>(); for (int i=1;i<=names.size();i++) row.add(rs.getString(i)); rows.add(row); }
                        more = offset + rows.size() < max && rs.next();
                    }
                }
                result = Map.of("columns", names, "keys", keys, "writable", writable, "rows", rows, "more", more);
            } else if (method.equals("adms_mysql_update")) {
                String col = data.get("column").getAsString(); JsonObject pk = data.getAsJsonObject("keys");
                if (!writable.contains(col) || !pk.keySet().equals(new HashSet<>(keys))) throw new IllegalArgumentException();
                // 保留主键索引查找，再对旧值做逐字节比较，避免不区分大小写的排序规则吞掉冲突。
                var conditions = keys.stream().map(k -> ident(k) + "=?").toList();
                String sql = "UPDATE " + target + " SET " + ident(col) + "=? WHERE " + String.join(" AND ",conditions) + " AND BINARY CAST(" + ident(col) + " AS CHAR) <=> BINARY ?";
                try (PreparedStatement st = c.prepareStatement(sql)) {
                    JsonElement v = data.get("value"), old = data.get("original");
                    st.setString(1,v.isJsonNull()?null:v.getAsString()); int i=2;
                    for (String key:keys) st.setString(i++,pk.get(key).getAsString());
                    st.setString(i,old.isJsonNull()?null:old.getAsString()); st.setQueryTimeout(timeout);
                    if (st.executeUpdate()!=1 || st.getWarnings()!=null) throw new SQLException("记录已变化或数据库未能完整保存");
                }
                result = Map.of("updated",1);
            } else throw new IllegalArgumentException();
            if (own) c.commit(); else c.releaseSavepoint(save);
            return result;
        } catch (Exception e) {
            try { if (own) c.rollback(); else if (save!=null) { c.rollback(save); c.releaseSavepoint(save); } }
            catch (SQLException failed) { own=false; e.addSuppressed(failed); c.close(); }
            throw e;
        } finally { if (own) c.setAutoCommit(true); }
    }
}
