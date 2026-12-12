package com.didregistration.didregistration.service;

import com.didregistration.didregistration.exception.DifException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.EdECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;

/**
 * Khóa của Internal Secret Mode (đặc tả DIF DID Registration): Registrar tự sinh khóa Ed25519 và ký thay Client.
 *
 *  - Khóa bí mật chỉ được lưu ở dạng đã mã hóa AES-256-GCM bằng khóa chủ REGISTRAR_MASTER_KEY
 *    (32 byte, base64; cấu hình ở máy chủ, không nằm trong cơ sở dữ liệu). DID được dùng làm dữ liệu
 *    xác thực kèm (AAD) nên không thể chép bản mã của DID này sang DID khác.
 *  - Mỗi DID có một mã quản lý ngẫu nhiên 256 bit, chỉ trả cho Client một lần lúc tạo; Registrar chỉ lưu
 *    bản băm SHA-256 và so sánh bằng thời gian hằng định.
 *  - Không cấu hình khóa chủ thì Internal Secret Mode bị tắt (Registrar vẫn chạy Client-managed bình thường).
 */
@Service
public class InternalKeyService {

    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKey masterKey;

    public InternalKeyService(@Value("${registrar.master-key:}") String masterKeyBase64) {
        if (masterKeyBase64 == null || masterKeyBase64.isBlank()) {
            this.masterKey = null;
            return;
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(masterKeyBase64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("registrar.master-key phải là base64 của 32 byte (sinh bằng: openssl rand -base64 32)");
        }
        if (raw.length != 32) {
            throw new IllegalStateException("registrar.master-key phải dài đúng 32 byte, nhận được " + raw.length);
        }
        this.masterKey = new SecretKeySpec(raw, "AES");
    }

    public boolean enabled() {
        return masterKey != null;
    }

    public void requireEnabled() {
        if (!enabled()) {
            throw new DifException(400, "internalSecretModeDisabled",
                    "Registrar chưa cấu hình khóa chủ (REGISTRAR_MASTER_KEY) nên chưa bật Internal Secret Mode; hãy dùng Client-managed Secret Mode");
        }
    }

    // ------------------------------------------------------------------ Ed25519

    public KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK không hỗ trợ Ed25519", e);
        }
    }

    /** 32 byte khóa công khai: phần cuối của mã hóa X.509 (SubjectPublicKeyInfo của Ed25519 luôn dài 44 byte) */
    public static byte[] rawPublic(PublicKey publicKey) {
        byte[] encoded = publicKey.getEncoded();
        return Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length);
    }

    /** 32 byte khóa bí mật (seed) theo RFC 8032, dùng cho trường d của JWK */
    public static byte[] rawPrivate(PrivateKey privateKey) {
        return ((EdECPrivateKey) privateKey).getBytes()
                .orElseThrow(() -> new IllegalStateException("Không đọc được khóa bí mật Ed25519"));
    }

    public static PrivateKey privateFromPkcs8(byte[] pkcs8) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Khóa bí mật đã lưu bị hỏng", e);
        }
    }

    /** Chữ ký Ed25519 (không băm trước) dạng base64 */
    public static String sign(PrivateKey privateKey, byte[] data) {
        try {
            Signature signature = Signature.getInstance("Ed25519");
            signature.initSign(privateKey);
            signature.update(data);
            return Base64.getEncoder().encodeToString(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Không ký được bằng khóa Ed25519", e);
        }
    }

    public static Map<String, Object> publicJwk(KeyPair keyPair) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", Base64.getUrlEncoder().withoutPadding().encodeToString(rawPublic(keyPair.getPublic())));
        return jwk;
    }

    private static final String B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /** publicKeyMultibase của Ed25519VerificationKey2020: "z" + base58btc(0xed 0x01 + 32 byte khóa công khai) */
    public static String publicMultibase(KeyPair keyPair) {
        byte[] raw = rawPublic(keyPair.getPublic());
        byte[] in = new byte[34];
        in[0] = (byte) 0xed;
        in[1] = 0x01;
        System.arraycopy(raw, 0, in, 2, 32);
        java.math.BigInteger n = new java.math.BigInteger(1, in);
        StringBuilder sb = new StringBuilder();
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        while (n.signum() > 0) {
            java.math.BigInteger[] qr = n.divideAndRemainder(base);
            sb.append(B58.charAt(qr[1].intValue()));
            n = qr[0];
        }
        for (int i = 0; i < in.length && in[i] == 0; i++) sb.append('1');
        return "z" + sb.reverse();
    }

    /** JWK có cả khóa bí mật (trường d): chỉ dùng khi Client yêu cầu returnSecrets */
    public static Map<String, Object> privateJwk(KeyPair keyPair) {
        Map<String, Object> jwk = publicJwk(keyPair);
        jwk.put("d", Base64.getUrlEncoder().withoutPadding().encodeToString(rawPrivate(keyPair.getPrivate())));
        return jwk;
    }

    // ------------------------------------------------------------------ mã hóa khóa bằng khóa chủ

    /** base64(iv 12 byte || bản mã có thẻ xác thực GCM 16 byte); DID là AAD */
    public String encrypt(byte[] plain, String did) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(did.getBytes(StandardCharsets.UTF_8));
            byte[] ct = cipher.doFinal(plain);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Không mã hóa được khóa bí mật", e);
        }
    }

    public byte[] decrypt(String blob, String did) {
        try {
            byte[] in = Base64.getDecoder().decode(blob);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, in, 0, GCM_IV_BYTES));
            cipher.updateAAD(did.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(in, GCM_IV_BYTES, in.length - GCM_IV_BYTES);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new DifException(500, "storedKeyUnreadable",
                    "Không giải mã được khóa đã lưu của DID (khóa chủ đã đổi hoặc dữ liệu bị sửa)", did);
        }
    }

    // ------------------------------------------------------------------ mã quản lý

    public static String newManagementToken() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static String hashToken(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** So sánh bằng thời gian hằng định để không lộ thông tin qua thời gian phản hồi */
    public static boolean tokenMatches(String token, String expectedHash) {
        if (token == null || token.isBlank() || expectedHash == null) return false;
        return MessageDigest.isEqual(hashToken(token).getBytes(StandardCharsets.US_ASCII),
                expectedHash.getBytes(StandardCharsets.US_ASCII));
    }
}
