package com.didregistration.didregistration.config;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/** Kiểm thử đơn vị ApiKeyFilter, không cần khởi động Spring hay cơ sở dữ liệu. */
class ApiKeyFilterTest {

    private static final String KEY = "test-key-123";
    private static String hash(String s) { return HexFormat.of().formatHex(ApiKeyFilter.sha256(s)); }
    private final ApiKeyFilter filter = new ApiKeyFilter("wallet-a:" + hash(KEY) + ",ui:" + hash("other"));

    private MockHttpServletResponse run(ApiKeyFilter f, String method, String uri, String auth, MockFilterChain chain) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(method, uri);
        if (auth != null) req.addHeader("Authorization", auth);
        MockHttpServletResponse res = new MockHttpServletResponse();
        f.doFilter(req, res, chain);
        return res;
    }

    @Test
    void validKeyPassesAndSetsClientId() throws Exception {
        MockFilterChain chain = new MockFilterChain();
        run(filter, "POST", "/1.0/create", "Bearer " + KEY, chain);
        assertNotNull(chain.getRequest(), "yêu cầu phải được chuyển tiếp");
        assertEquals("wallet-a", chain.getRequest().getAttribute(ApiKeyFilter.CLIENT_ID_ATTRIBUTE));
    }

    @Test
    void missingKeyOnDifEndpointReturns401WithDifBody() throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse res = run(filter, "POST", "/1.0/deactivate", null, chain);
        assertNull(chain.getRequest());
        assertEquals(401, res.getStatus());
        assertEquals("Bearer", res.getHeader("WWW-Authenticate"));
        assertTrue(res.getContentAsString().contains("\"reason\":\"missingApiKey\""));
        assertTrue(res.getContentAsString().contains("\"state\":\"failed\""));
    }

    @Test
    void wrongKeyOnApiEndpointReturns401WithApiErrorBody() throws Exception {
        MockHttpServletResponse res = run(filter, "GET", "/api/v1/dids", "Bearer wrong", new MockFilterChain());
        assertEquals(401, res.getStatus());
        assertTrue(res.getContentAsString().startsWith("{\"error\":{\"code\":\"invalidApiKey\""));
    }

    @Test
    void publicEndpointsAndPreflightAreNotFiltered() throws Exception {
        for (String uri : new String[]{"/1.0/methods", "/1.0/properties", "/1.0/did-document", "/ui/create", "/"}) {
            MockFilterChain chain = new MockFilterChain();
            run(filter, "GET", uri, null, chain);
            assertNotNull(chain.getRequest(), uri);
        }
        MockFilterChain chain = new MockFilterChain();
        run(filter, "OPTIONS", "/1.0/create", null, chain);
        assertNotNull(chain.getRequest());
    }

    @Test
    void noKeysConfiguredRejectsEverything() throws Exception {
        MockHttpServletResponse res = run(new ApiKeyFilter(""), "POST", "/1.0/create", "Bearer " + KEY, new MockFilterChain());
        assertEquals(401, res.getStatus());
    }

    @Test
    void malformedOrDuplicateConfigFailsAtStartup() {
        assertThrows(IllegalStateException.class, () -> new ApiKeyFilter("bad:1234"));
        assertThrows(IllegalStateException.class, () -> new ApiKeyFilter("a:" + hash(KEY) + ",a:" + hash("x")));
    }
}
