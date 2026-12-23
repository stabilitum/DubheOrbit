package com.dbx.agent.uxdb;

import com.dbx.agent.MultiSessionJsonRpcServer;
import com.dbx.agent.PostgresLikeAgent;
import com.dbx.agent.PostgresLikeAgentProfile;

public final class UxdbAgent extends PostgresLikeAgent {
    public static final PostgresLikeAgentProfile UXDB_PROFILE = new PostgresLikeAgentProfile(
        "com.uxsino.uxdb.Driver",
        "jdbc:uxdb://{host}:{port}/{database}?sslmode=verify-full",
        52025,
        "ux_catalog",
        "ux_"
    );

    public UxdbAgent() {
        super(UXDB_PROFILE);
    }

    @Override public boolean permitsAutomaticReconnect() { return false; }
    @Override public boolean supportsConnectionPooling() { return false; }

    public static void main(String[] args) {
        new MultiSessionJsonRpcServer(UxdbAgent::new).run();
    }
}
