package com.coding.springsecurity.service;

import com.coding.springsecurity.entity.RefreshToken;
import com.coding.springsecurity.entity.User;
import com.coding.springsecurity.exception.InvalidTokenException;
import com.coding.springsecurity.repo.RefreshTokenRepository;
import com.coding.springsecurity.security.JwtTokenProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private static final long REFRESH_TOKEN_VALIDITY_MS = 7 * 24 * 60 * 60 * 1000L; // 7 days

    private final RefreshTokenRepository refreshTokenRepository;
    private final UserService userService;
    private final JwtTokenProvider tokenProvider;

    /**
     * Creates a new refresh token for a user.
     * Enforces the session limit by evicting the oldest session if necessary.
     *
     * @param user the user for whom to create the token
     * @return the created RefreshToken entity
     */
    @Transactional
    public RefreshToken createRefreshToken(User user) {
        // Enforce session limit before creating a new token
        enforceSessionLimit(user);

        RefreshToken refreshToken = RefreshToken.builder()
                .token(UUID.randomUUID().toString())
                .user(user)
                .expiryDate(Instant.now().plusMillis(REFRESH_TOKEN_VALIDITY_MS))
                .build();

        return refreshTokenRepository.save(refreshToken);
    }

    /**
     * Refreshes the access token using a valid refresh token.
     * Implements token rotation: the old token is deleted, and a new pair is generated.
     *
     * @param refreshTokenValue the refresh token string from the cookie
     * @return a new pair of access and refresh tokens
     * @throws InvalidTokenException if the token is invalid or expired
     */
    @Transactional
    public TokenPair refreshAccessToken(String refreshTokenValue) {
        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenValue)
                .orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));

        // Check expiration
        if (refreshToken.isExpired()) {
            throw new InvalidTokenException("Refresh token has expired");
        }

        User user = refreshToken.getUser();

        // Rotate: delete the old token
        refreshTokenRepository.delete(refreshToken);
        log.debug("Old refresh token deleted for user: {}", user.getUsername());

        // Create a new refresh token (this also enforces session limit)
        RefreshToken newRefreshToken = createRefreshToken(user);

        // Generate a new access token
        String newAccessToken = tokenProvider.generateAccessToken(user);

        return new TokenPair(newAccessToken, newRefreshToken.getToken());
    }

    /**
     * Deletes a refresh token by its value (used during logout).
     *
     * @param token the token value
     */
    @Transactional
    public void deleteByToken(String token) {
        refreshTokenRepository.findByToken(token)
                .ifPresent(refreshTokenRepository::delete);
        log.debug("Refresh token deleted: {}", token);
    }

    /**
     * Deletes all refresh tokens for a user (force logout all sessions).
     *
     * @param userId the user ID
     */
    @Transactional
    public void deleteAllByUser(Long userId) {
        User user = userService.getUserById(userId);
        refreshTokenRepository.deleteAllByUser(user);
        log.info("All refresh tokens deleted for user: {}", user.getUsername());
    }

    /**
     * Enforces the session limit for a user by evicting the oldest session
     * if the current number of active sessions exceeds the allowed limit.
     *
     * @param user the user
     */
    private void enforceSessionLimit(User user) {
        int limit = user.getSessionLimitCount();
        long activeSessions = refreshTokenRepository.countByUser(user);

        if (activeSessions >= limit) {
            // Evict the oldest session until we are under the limit
            long toDelete = activeSessions - limit + 1; // because we are about to add one more
            for (int i = 0; i < toDelete; i++) {
                refreshTokenRepository.findFirstByUserOrderByCreatedAtAsc(user)
                        .ifPresent(refreshTokenRepository::delete);
            }
            log.info("Evicted {} oldest session(s) for user {} to enforce limit of {}",
                    toDelete, user.getUsername(), limit);
        }
    }

    /**
     * (Optional) Scheduled cleanup of expired tokens.
     * Should be called periodically (e.g., every hour).
     */
    @Transactional
    public int deleteAllExpiredTokens() {
        int deleted = refreshTokenRepository.deleteAllExpired(Instant.now());
        log.info("Deleted {} expired refresh tokens", deleted);
        return deleted;
    }

    /**
     * Simple DTO for returning a token pair.
     */
    public record TokenPair(String accessToken, String refreshToken) {
    }
}
