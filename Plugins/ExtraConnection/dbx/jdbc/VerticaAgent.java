package com.dbx.agent.vertica;

import com.dbx.agent.ConfiguredJdbcAgent;
import com.dbx.agent.JdbcAgentProfile;
import com.dbx.agent.MultiSessionJsonRpcServer;

public final class VerticaAgent extends ConfiguredJdbcAgent {
    public static final JdbcAgentProfile VERTICA_PROFILE = new JdbcAgentProfile(
        "com.vertica.jdbc.Driver",
        "jdbc:vertica://{host}:{port}/{database}?TLSMode=verify-full&ConnectionLoadBalance=false&SessionTransferSupport=false&DisableCopyLocal=true",
        5433
    );

    public VerticaAgent() {
        super(VERTICA_PROFILE);
    }

    @Override public boolean permitsAutomaticReconnect() { return false; }
    @Override public boolean supportsConnectionPooling() { return false; }

    public static void main(String[] args) {
        new MultiSessionJsonRpcServer(VerticaAgent::new).run();
    }
}
