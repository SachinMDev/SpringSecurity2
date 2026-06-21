package com.coding.springsecurity.repo;

import com.coding.springsecurity.entity.RefreshToken;
import com.coding.springsecurity.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    /**
     * Find a refresh token by its token string.
     *
     * @param token the token value
     * @return Optional containing the token if found
     */
    Optional<RefreshToken> findByToken(String token);

    /**
     * Count active refresh tokens for a given user.
     * Used to enforce session limits.
     *
     * @param user the user
     * @return number of active tokens
     */
    long countByUser(User user);

    /**
     * Find the oldest (first created) refresh token for a user.
     * Used to evict the oldest session when the limit is exceeded.
     *
     * @param user the user
     * @return Optional containing the oldest token
     */
    Optional<RefreshToken> findFirstByUserOrderByCreatedAtAsc(User user);

    /**
     * Delete all refresh tokens belonging to a user.
     * Useful for forcing logout across all devices.
     *
     * @param user the user
     */
    @Transactional
    @Modifying
    void deleteAllByUser(User user);

    /**
     * Delete all refresh tokens that have expired before a given timestamp.
     * Useful for a scheduled cleanup job.
     *
     * @param expiryThreshold the instant before which tokens are considered expired
     * @return the number of deleted tokens
     */
    @Transactional
    @Modifying
    @Query("DELETE FROM RefreshToken rt WHERE rt.expiryDate < :threshold")
    int deleteAllExpired(@Param("threshold") Instant expiryThreshold);

    /**
     * Count active sessions for a user excluding a specific token (e.g., during rotation).
     * Not strictly required but can be useful for advanced logic.
     *
     * @param user the user
     * @param excludeTokenId token ID to exclude
     * @return count of active tokens other than the excluded one
     */
    @Query("SELECT COUNT(rt) FROM RefreshToken rt WHERE rt.user = :user AND rt.id != :excludeTokenId")
    long countByUserExcludingToken(@Param("user") User user, @Param("excludeTokenId") Long excludeTokenId);
}
