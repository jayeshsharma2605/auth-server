package com.example.authserver.mfa;

import jakarta.persistence.*;

import java.time.Instant;

/** One MFA recovery code of a user (table mfa_recovery_code). Only the hash is stored. */
@Entity
@Table(name = "mfa_recovery_code")
public class MfaRecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "code_hash", nullable = false, length = 64)
    private String codeHash;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected MfaRecoveryCode() {
        // required by JPA
    }

    public MfaRecoveryCode(Long userId, String codeHash) {
        this.userId = userId;
        this.codeHash = codeHash;
    }

    public String getCodeHash() { return codeHash; }
    public boolean isUnused() { return usedAt == null; }
    public void markUsed(Instant now) { this.usedAt = now; }
}
