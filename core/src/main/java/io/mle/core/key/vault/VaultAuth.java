package io.mle.core.key.vault;

import java.util.Map;
import java.util.Objects;

/** How the key provider authenticates to Vault. */
public sealed interface VaultAuth permits VaultAuth.Token, VaultAuth.AppRole {

    /** A fixed Vault token, e.g. from the VAULT_TOKEN environment variable or an agent sink file. */
    static VaultAuth token(String token) {
        return new Token(token);
    }

    /** AppRole login ({@code POST /v1/auth/<mount>/login}); the token is renewed by logging in again. */
    static VaultAuth appRole(String roleId, String secretId) {
        return new AppRole(roleId, secretId, "approle");
    }

    /** AppRole login with a custom auth mount path. */
    static VaultAuth appRole(String roleId, String secretId, String mount) {
        return new AppRole(roleId, secretId, mount);
    }

    record Token(String token) implements VaultAuth {
        public Token {
            Objects.requireNonNull(token, "token");
        }

        @Override
        public String toString() {
            return "Token[***]";
        }
    }

    record AppRole(String roleId, String secretId, String mount) implements VaultAuth {
        public AppRole {
            Objects.requireNonNull(roleId, "roleId");
            Objects.requireNonNull(secretId, "secretId");
            Objects.requireNonNull(mount, "mount");
        }

        Map<String, Object> loginBody() {
            return Map.of("role_id", roleId, "secret_id", secretId);
        }

        @Override
        public String toString() {
            return "AppRole[roleId=" + roleId + ", mount=" + mount + "]";
        }
    }
}
