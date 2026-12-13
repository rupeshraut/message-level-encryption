package io.mle.core;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import javax.sql.DataSource;

/**
 * Shared {@link ReplayCache} on a relational database: one row per accepted message id, made unique
 * by the primary key, so two instances racing on the same {@code jti} cannot both win. Plain JDBC,
 * no extra dependency. Table (see {@link #createTableSql()}):
 *
 * <pre>
 * CREATE TABLE mle_replay (jti VARCHAR(128) PRIMARY KEY, expires_at BIGINT NOT NULL)
 * </pre>
 *
 * {@code expires_at} is epoch milliseconds. Expired rows are deleted every {@code purgeEvery} calls
 * (default 1,000), and an expired row never blocks its id. Database errors propagate as
 * {@link IllegalStateException}, so the message is not accepted (fail closed).
 */
public final class JdbcReplayCache implements ReplayCache {

    private final DataSource dataSource;
    private final String table;
    private final Clock clock;
    private final int purgeEvery;
    private final AtomicLong calls = new AtomicLong();

    public JdbcReplayCache(DataSource dataSource) {
        this(dataSource, "mle_replay", Clock.systemUTC(), 1_000);
    }

    public JdbcReplayCache(DataSource dataSource, String table, Clock clock, int purgeEvery) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
        if (!table.matches("[A-Za-z_][A-Za-z0-9_.]*")) {
            throw new IllegalArgumentException("Invalid table name: " + table);
        }
        this.table = table;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.purgeEvery = Math.max(1, purgeEvery);
    }

    /** DDL for the table; works on PostgreSQL, Oracle (use NUMBER(19)), SQL Server, MySQL, H2. */
    public String createTableSql() {
        return "CREATE TABLE " + table + " (jti VARCHAR(128) PRIMARY KEY, expires_at BIGINT NOT NULL)";
    }

    /** Creates the table unless it exists. For tests and simple setups; use your migration tool in production. */
    public void createTableIfMissing() {
        try (Connection c = dataSource.getConnection()) {
            try (var rs = c.getMetaData().getTables(null, null, null, new String[] {"TABLE"})) {
                while (rs.next()) {
                    if (table.equalsIgnoreCase(rs.getString("TABLE_NAME"))) {
                        return;
                    }
                }
            }
            try (Statement s = c.createStatement()) {
                s.execute(createTableSql());
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Cannot create replay table " + table + ": " + e.getMessage(), e);
        }
    }

    @Override
    public boolean markIfFirstSeen(String messageId, Instant expiresAt) {
        if (messageId.length() > 128) {
            return false; // our own ids are 36-character UUIDs
        }
        long now = clock.millis();
        try (Connection c = dataSource.getConnection()) {
            if (calls.incrementAndGet() % purgeEvery == 0) {
                purge(c, now);
            }
            if (insert(c, messageId, expiresAt.toEpochMilli())) {
                return true;
            }
            // Present: a replay, unless the row has expired (then take it over).
            try (PreparedStatement ps = c.prepareStatement(
                    "UPDATE " + table + " SET expires_at = ? WHERE jti = ? AND expires_at < ?")) {
                ps.setLong(1, expiresAt.toEpochMilli());
                ps.setString(2, messageId);
                ps.setLong(3, now);
                return ps.executeUpdate() == 1;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Replay store unavailable: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean isSeen(String messageId) {
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM " + table + " WHERE jti = ? AND expires_at >= ?")) {
            ps.setString(1, messageId);
            ps.setLong(2, clock.millis());
            try (var rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Replay store unavailable: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean supportsLookup() {
        return true;
    }

    private boolean insert(Connection c, String id, long expires) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + table + " (jti, expires_at) VALUES (?, ?)")) {
            ps.setString(1, id);
            ps.setLong(2, expires);
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            if (isDuplicateKey(e)) {
                if (!c.getAutoCommit()) {
                    c.rollback(); // PostgreSQL aborts the transaction after an error
                }
                return false;
            }
            throw e;
        }
    }

    private void purge(Connection c, long now) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("DELETE FROM " + table + " WHERE expires_at < ?")) {
            ps.setLong(1, now);
            ps.executeUpdate();
        }
    }

    private static boolean isDuplicateKey(SQLException e) {
        String state = e.getSQLState();
        return e instanceof java.sql.SQLIntegrityConstraintViolationException
                || (state != null && state.startsWith("23"));
    }
}
