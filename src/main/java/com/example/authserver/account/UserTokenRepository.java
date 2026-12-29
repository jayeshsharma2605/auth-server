package com.example.authserver.account;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface UserTokenRepository extends JpaRepository<UserToken, Long> {

    Optional<UserToken> findByTokenHash(String tokenHash);

    /** Old links: expired or used. Run by the cleanup job. */
    @Modifying
    @Query("delete from UserToken t where t.expiresAt < :now or t.usedAt is not null")
    int deleteUsedOrExpired(@Param("now") Instant now);

    /** A new link replaces older unused ones of the same kind. */
    @Modifying
    @Query("update UserToken t set t.usedAt = :now where t.user.id = :userId and t.purpose = :purpose and t.usedAt is null")
    int invalidateOpen(@Param("userId") Long userId, @Param("purpose") UserToken.Purpose purpose, @Param("now") Instant now);
}
