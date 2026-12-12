package com.didregistration.didregistration.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Xác thực Client bằng API key (header {@code Authorization: Bearer <api-key>}).
 *
 * Đặc tả DID Registration không quy định cách Registrar xác thực Client. Bộ lọc này trả lời câu hỏi
 * "ai được dùng Registrar và tiêu phí của tài khoản trả phí"; quyền thay đổi DID vẫn do chữ ký của
 * khóa kiểm soát DID (Client-managed) hoặc mã quản lý (Internal) quyết định.
 *
 * Cấu hình: registrar.api-keys = "tên-client:sha256hex(api-key),tên-khác:..." (biến môi trường REGISTRAR_API_KEYS).
 * Registrar chỉ lưu giá trị băm SHA-256 của khóa. Nếu không cấu hình khóa nào, mọi yêu cầu tới các
 * điểm cuối được bảo vệ đều bị từ chối (không chạy khi thiếu xác thực).
 *
 * Bảo vệ: POST /1.0/create, /1.0/update, /1.0/deactivate và mọi đường dẫn /api/v1/**.
 * Công khai: /1.0/methods, /1.0/properties, /1.0/did-document, trang /ui và tệp tĩnh.
 */
@Component
public class ApiKeyFilter extends OncePerRequestFilter {

    /** Tên thuộc tính của request chứa tên Client đã xác thực (ghi vào did_operation.client_id). */
    public static final String CLIENT_ID_ATTRIBUTE = "registrar.clientId";

    private static final Logger log = LoggerFactory.getLogger(ApiKeyFilter.class);
    private static final Set<String> PROTECTED_DIF = Set.of("/1.0/create", "/1.0/update", "/1.0/deactivate");

    private final Map<String, byte[]> clients;

    public ApiKeyFilter(@Value("${registrar.api-keys:}") String config) {
        this.clients = Collections.unmodifiableMap(parse(config));
        if (clients.isEmpty()) {
            log.warn("Chưa cấu hình REGISTRAR_API_KEYS: mọi yêu cầu tới /1.0/create|update|deactivate và /api/v1/** sẽ bị từ chối");
        } else {
            log.info("API key: đã nạp {} Client {}", clients.size(), clients.keySet());
        }
    }

    /** Đọc "tên:sha256hex,tên:sha256hex". Sai định dạng thì dừng khởi động thay vì chạy với cấu hình sai. */
    static Map<String, byte[]> parse(String config) {
        Map<String, byte[]> result = new LinkedHashMap<>();
        if (config == null || config.isBlank()) return result;
        for (String entry : config.split(",")) {
            if (entry.isBlank()) continue;
            String[] parts = entry.trim().split(":", 2);
            if (parts.length != 2 || parts[0].isBlank() || !parts[1].matches("[0-9a-fA-F]{64}")) {
                throw new IllegalStateException("registrar.api-keys: mỗi mục phải có dạng tên-client:sha256hex (64 ký tự hex), nhận được: "
                        + (parts.length > 0 ? parts[0] + ":..." : entry));
            }
            if (result.put(parts[0].trim(), HexFormat.of().parseHex(parts[1])) != null) {
                throw new IllegalStateException("registrar.api-keys: trùng tên Client " + parts[0].trim());
            }
        }
        return result;
    }

    static boolean isProtected(String path) {
        return PROTECTED_DIF.contains(path) || path.startsWith("/api/v1/");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // yêu cầu CORS preflight (OPTIONS) không mang header Authorization nên không chặn
        return "OPTIONS".equalsIgnoreCase(request.getMethod()) || !isProtected(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientId = authenticate(request.getHeader("Authorization"));
        if (clientId == null) {
            boolean missing = request.getHeader("Authorization") == null;
            String code = missing ? "missingApiKey" : "invalidApiKey";
            String message = missing ? "Thiếu header Authorization: Bearer <api-key>" : "API key không hợp lệ";
            log.warn("Từ chối {} {}: {}", request.getMethod(), request.getRequestURI(), code);
            reject(request.getRequestURI(), response, code, message);
            return;
        }
        request.setAttribute(CLIENT_ID_ATTRIBUTE, clientId);
        chain.doFilter(request, response);
    }

    /** Trả tên Client nếu header chứa API key hợp lệ, ngược lại trả null. */
    String authenticate(String header) {
        if (header == null || header.length() < 7 || !header.regionMatches(true, 0, "Bearer ", 0, 7)) return null;
        String key = header.substring(7).trim();
        if (key.isEmpty()) return null;
        byte[] digest = sha256(key);
        String match = null;
        for (Map.Entry<String, byte[]> c : clients.entrySet()) {
            // so sánh theo thời gian không đổi; duyệt hết danh sách để không lộ vị trí khóa khớp
            if (MessageDigest.isEqual(digest, c.getValue()) && match == null) match = c.getKey();
        }
        return match;
    }

    private static void reject(String path, HttpServletResponse response, String code, String message) throws IOException {
        response.setStatus(401);
        response.setHeader("WWW-Authenticate", "Bearer");
        response.setContentType("application/json;charset=UTF-8");
        String body = path.startsWith("/api/v1/")
                ? "{\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}}"
                : "{\"jobId\":null,\"didState\":{\"state\":\"failed\",\"did\":null,\"reason\":\"" + code
                  + "\",\"description\":\"" + message + "\"},\"didRegistrationMetadata\":{},\"didDocumentMetadata\":{}}";
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    /** Tên Client của request hiện tại (do bộ lọc gán), hoặc null nếu không ở trong request HTTP. */
    public static String currentClientId() {
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        Object v = attrs == null ? null : attrs.getAttribute(CLIENT_ID_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
        return v instanceof String s ? s : null;
    }

    /**
     * Thao tác có thuộc Client hiện tại không. Bản ghi tạo trước khi có API key (client_id = null)
     * được coi là dùng chung để không làm hỏng dữ liệu cũ.
     */
    public static boolean ownedByCurrentClient(String operationClientId) {
        return operationClientId == null || operationClientId.equals(currentClientId());
    }

    static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
