package adms;

import com.dbx.agent.ConfiguredJdbcAgent;
import com.dbx.agent.DatabaseAgent;
import com.dbx.agent.JdbcAgentProfile;
import com.dbx.agent.MultiSessionJsonRpcServer;
import com.dbx.agent.PostgresLikeAgent;
import com.dbx.agent.PostgresLikeAgentProfile;

/** 每个进程仅服务一个 ADMS 标签页；禁用跨请求借还连接，以保留事务及会话变量。 */
public final class WorkspaceAgent {
    private static DatabaseAgent postgres(String driver, String url) {
        // systemd 隔离了用户主目录。信任根仅由启动进程指定，不接受连接请求提供的路径。
        String roots = System.getProperty("adms.database.rootCert", "/etc/ssl/certs/ca-certificates.crt");
        url += "&sslrootcert=" + java.net.URLEncoder.encode(roots, java.nio.charset.StandardCharsets.UTF_8);
        return new PostgresLikeAgent(new PostgresLikeAgentProfile(driver, url)) {
            @Override public boolean permitsAutomaticReconnect() { return false; }
            @Override public boolean supportsConnectionPooling() { return false; }
        };
    }

    private static DatabaseAgent jdbc(String driver, String url) {
        return new ConfiguredJdbcAgent(new JdbcAgentProfile(driver, url)) {
            @Override public boolean permitsAutomaticReconnect() { return false; }
            @Override public boolean supportsConnectionPooling() { return false; }
        };
    }

    private static DatabaseAgent create(String family) {
        return switch (family) {
            case "snowflake" -> new com.dbx.agent.snowflake.SnowflakeAgent();
            case "postgres" -> postgres("org.postgresql.Driver", "jdbc:postgresql://{host}:{port}/{database}?sslmode=verify-full");
            case "mariadb" -> jdbc("org.mariadb.jdbc.Driver", "jdbc:mariadb://{host}:{port}/{database}?sslMode=verify-full&allowLocalInfile=false&fallbackToSystemTrustStore=true&useCatalogTerm=SCHEMA");
            case "sqlserver" -> jdbc("com.microsoft.sqlserver.jdbc.SQLServerDriver", "jdbc:sqlserver://{host}:{port};databaseName={database};encrypt=true;trustServerCertificate=false");
            default -> throw new IllegalArgumentException("未发布的驱动");
        };
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[1].equals("check")) {
            create(args[0]);
            String url = switch (args[0]) {
                case "snowflake" -> {
                    Class.forName("net.snowflake.client.jdbc.SnowflakeDriver");
                    // 只检查驱动识别 URL；没有凭据，也不向租户发起连接。
                    String host = "adms-ci.snowflakecomputing.com";
                    String inferred = com.dbx.agent.snowflake.SnowflakeAgent.buildUrl(
                        new com.dbx.agent.ConnectParams(host, 443, "", "", "", "", "", false));
                    java.sql.DriverManager.getDriver(inferred);
                    yield com.dbx.agent.snowflake.SnowflakeAgent.buildUrl(new com.dbx.agent.ConnectParams(
                        host, 443, "ADMS_TEST", "", "", "&account=adms-ci&warehouse=ADMS_TEST", "", false));
                }
                case "postgres" -> "jdbc:postgresql://localhost/test";
                case "mariadb" -> "jdbc:mariadb://localhost/test";
                case "sqlserver" -> "jdbc:sqlserver://localhost";
                default -> throw new IllegalArgumentException();
            };
            java.sql.DriverManager.getDriver(url);
            return;
        }
        if (args.length != 1) throw new IllegalArgumentException("缺少驱动标识");
        new MultiSessionJsonRpcServer(() -> create(args[0])).run();
    }
}
