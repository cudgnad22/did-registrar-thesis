package com.didregistration.didregistration.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/**
 * Khóa của DID do Registrar giữ ở Internal Secret Mode (storeSecrets = true).
 * Một DID có thể có nhiều khóa (mỗi khóa gắn với các quan hệ xác minh khác nhau):
 *   keys_json         : {"<kid>": "<khóa bí mật PKCS#8 đã mã hóa AES-256-GCM>", ...}
 *   pending_keys_json : khóa mới sinh khi cập nhật, lưu TRƯỚC khi gửi giao dịch, chỉ thành khóa chính thức khi mạng xác nhận
 * key_id / encrypted_key giữ một khóa authentication (cột cũ, giữ để tương thích dữ liệu đã có).
 * Mã quản lý chỉ có ở dạng băm SHA-256.
 */
@Entity
@Table(name = "did_secret")
public class DidSecretEntity {

    @Id
    @Column(name = "did_string", nullable = false)
    private String didString;

    @Column(name = "key_id", nullable = false)
    private String keyId;

    @Column(name = "encrypted_key", nullable = false, columnDefinition = "TEXT")
    private String encryptedKey;

    @Column(name = "keys_json", columnDefinition = "TEXT")
    private String keysJson;

    @Column(name = "pending_keys_json", columnDefinition = "TEXT")
    private String pendingKeysJson;

    @Column(name = "token_hash", nullable = false, length = 64)
    private String tokenHash;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    protected DidSecretEntity() {
        // required by JPA
    }

    public DidSecretEntity(String didString, String keyId, String encryptedKey, String keysJson, String tokenHash) {
        this.didString = didString;
        this.keyId = keyId;
        this.encryptedKey = encryptedKey;
        this.keysJson = keysJson;
        this.tokenHash = tokenHash;
        this.createdAt = LocalDateTime.now();
        this.updatedAt = this.createdAt;
    }

    /** Đặt lại toàn bộ khóa đang giữ (sau khi mạng xác nhận), xóa khóa chờ */
    public void replaceKeys(String primaryKeyId, String primaryEncryptedKey, String keysJson) {
        this.keyId = primaryKeyId;
        this.encryptedKey = primaryEncryptedKey;
        this.keysJson = keysJson;
        this.pendingKeysJson = null;
        this.updatedAt = LocalDateTime.now();
    }

    public void setPendingKeysJson(String pendingKeysJson) {
        this.pendingKeysJson = pendingKeysJson;
        this.updatedAt = LocalDateTime.now();
    }

    public String getDidString() { return didString; }
    public String getKeyId() { return keyId; }
    public String getEncryptedKey() { return encryptedKey; }
    public String getKeysJson() { return keysJson; }
    public String getPendingKeysJson() { return pendingKeysJson; }
    public String getTokenHash() { return tokenHash; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public LocalDateTime getUpdatedAt() { return updatedAt; }
}
