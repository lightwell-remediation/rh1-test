package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuditedCodeDataProviderAuditTest {

    private AuditedCodeDataProvider provider;
    private Client client;

    @BeforeEach
    void setUp() {
        client = new Client("audit-client", "audit-secret", true);
        client.setRedirectUris(List.of("http://localhost:8080/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));

        provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();
    }

    /**
     * The audit trail must record each genuine redemption without making the
     * code redeemable again: a replayed removeCodeGrant returns null and does
     * not add a second audit entry.
     */
    @Test
    void replayDoesNotExtendAuditTrailOrReissueGrant() throws Exception {
        AuthorizationCodeRegistration registration = new AuthorizationCodeRegistration();
        registration.setClient(client);
        registration.setRedirectUri("http://localhost:8080/callback");
        registration.setRequestedScope(List.of("read"));
        registration.setApprovedScope(List.of("read"));

        ServerAuthorizationCodeGrant issued = provider.createCodeGrant(registration);
        String code = issued.getCode();

        ServerAuthorizationCodeGrant first = provider.removeCodeGrant(code);
        assertThat(first).isNotNull();
        assertThat(provider.auditedCodeCount()).isEqualTo(1);

        ServerAuthorizationCodeGrant replay = provider.removeCodeGrant(code);
        assertThat(replay).isNull();
        assertThat(provider.auditedCodeCount()).isEqualTo(1);
    }
}
