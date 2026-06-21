package com.coding.springsecurity.service;

import com.coding.springsecurity.entity.User;
import com.coding.springsecurity.constants.PlanType;
import com.coding.springsecurity.repo.UserRepository;
import com.coding.springsecurity.repo.RefreshTokenRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserService implements UserDetailsService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Spring Security method to load user by username.
     * Used during authentication.
     *
     * @param username the username
     * @return UserDetails object with authorities
     * @throws UsernameNotFoundException if user not found
     */
    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with username: " + username));

        // Create authorities based on the user's plan (or any roles)
        List<SimpleGrantedAuthority> authorities = Collections.singletonList(
                new SimpleGrantedAuthority("ROLE_" + user.getActivePlan().name())
        );

        return new org.springframework.security.core.userdetails.User(
                user.getUsername(),
                user.getPassword(),
                authorities
        );
    }

    /**
     * Find a user by username.
     *
     * @param username the username
     * @return Optional containing the user if found
     */
    @Transactional(readOnly = true)
    public Optional<User> findByUsername(String username) {
        return userRepository.findByUsername(username);
    }

    /**
     * Find a user by ID.
     *
     * @param userId the user ID
     * @return the User entity
     * @throws IllegalArgumentException if user not found
     */
    @Transactional(readOnly = true)
    public User getUserById(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found with ID: " + userId));
    }

    /**
     * Create a new user (registration).
     *
     * @param username the desired username
     * @param rawPassword the plain text password (will be encoded)
     * @param initialPlan the initial subscription plan (default FREE if null)
     * @return the created User
     * @throws IllegalArgumentException if username already exists
     */
    @Transactional
    public User createUser(String username, String rawPassword, PlanType initialPlan) {
        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already exists: " + username);
        }

        PlanType plan = (initialPlan != null) ? initialPlan : PlanType.FREE;
        int sessionLimit = getSessionLimitForPlan(plan);

        User user = User.builder()
                .username(username)
                .password(passwordEncoder.encode(rawPassword))
                .activePlan(plan)
                .sessionLimitCount(sessionLimit)
                .build();

        return userRepository.save(user);
    }

    /**
     * Update the user's active plan.
     * Also adjusts the session limit count accordingly.
     *
     * @param userId  the user ID
     * @param newPlan the new plan
     * @return the updated User
     * @throws IllegalArgumentException if user not found
     */
    @Transactional
    public User updateUserPlan(Long userId, PlanType newPlan) {
        User user = getUserById(userId);
        int newLimit = getSessionLimitForPlan(newPlan);

        user.setActivePlan(newPlan);
        user.setSessionLimitCount(newLimit);

        // Optionally, we could revoke excess sessions if current count exceeds new limit.
        // This is optional; the service will enforce the limit on future token creation.
        // But to be proactive, you might want to remove the oldest sessions immediately:
        enforceSessionLimitOnUpdate(user);

        return userRepository.save(user);
    }

    /**
     * Updates only the session limit count (if needed independently of plan).
     *
     * @param userId   the user ID
     * @param newLimit the new session limit
     * @return the number of updated rows (should be 1)
     */
    @Transactional
    public int updateSessionLimit(Long userId, int newLimit) {
        return userRepository.updateSessionLimit(userId, newLimit);
    }

    /**
     * Retrieves the session limit for a given plan.
     * You can define these values as constants or in a config.
     *
     * @param plan the plan type
     * @return the allowed number of concurrent sessions
     */
    private int getSessionLimitForPlan(PlanType plan) {
        return switch (plan) {
            case FREE -> 1;
            case BASIC -> 3;
            case PREMIUM -> 5;
        };
    }

    /**
     * Helper to enforce session limit when a user updates their plan.
     * If the new limit is lower than the current number of sessions,
     * evict the oldest sessions until the count matches the new limit.
     *
     * @param user the user whose sessions need trimming
     */
    private void enforceSessionLimitOnUpdate(User user) {
        int limit = user.getSessionLimitCount();
        long currentActive = refreshTokenRepository.countByUser(user);
        if (currentActive > limit) {
            // Find the oldest tokens to delete
            long toDelete = currentActive - limit;
            for (int i = 0; i < toDelete; i++) {
                refreshTokenRepository.findFirstByUserOrderByCreatedAtAsc(user)
                        .ifPresent(refreshTokenRepository::delete);
            }
        }
    }

    /**
     * Delete all refresh tokens for a user (force logout all sessions).
     *
     * @param userId the user ID
     */
    @Transactional
    public void revokeAllUserSessions(Long userId) {
        User user = getUserById(userId);
        refreshTokenRepository.deleteAllByUser(user);
        log.info("All sessions revoked for user: {}", user.getUsername());
    }

    /**
     * Get a list of all users on a specific plan.
     *
     * @param plan the plan type
     * @return list of users
     */
    @Transactional(readOnly = true)
    public List<User> getUsersByPlan(PlanType plan) {
        return userRepository.findByActivePlan(plan);
    }
}