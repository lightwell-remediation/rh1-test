package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AuditedCodeDataProviderTest {

    private AuditedCodeDataProvider provider;
    private Client client;

    @BeforeEach
    void setUp() {
        client = new Client("hello-world-client", "hello-world-secret", true);
        client.setRedirectUris(List.of("http://localhost:8080/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));

        provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();
    }

    /**
     * States the RFC 6749 contract that an authorization code is single-use:
     * once redeemed, the same code must not grant a second redemption.
     */
    @Test
    void authorizationCodeCannotBeRedeemedMoreThanOnce() throws Exception {
        AuthorizationCodeRegistration registration = new AuthorizationCodeRegistration();
        registration.setClient(client);
        registration.setRedirectUri("http://localhost:8080/callback");
        registration.setRequestedScope(List.of("read"));
        registration.setApprovedScope(List.of("read"));

        ServerAuthorizationCodeGrant issued = provider.createCodeGrant(registration);
        String code = issued.getCode();

        ServerAuthorizationCodeGrant first = provider.removeCodeGrant(code);
        assertThat(first).as("first redemption of a fresh authorization code").isNotNull();

        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);
        assertThat(second)
                .as("an authorization code must not be redeemable more than once")
                .isNull();
    }
}
