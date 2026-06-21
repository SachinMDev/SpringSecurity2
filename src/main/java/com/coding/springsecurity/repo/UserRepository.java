package com.coding.springsecurity.repo;

import com.coding.springsecurity.entity.User;
import com.coding.springsecurity.constants.PlanType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    /**
     * Finds a user by their unique username.
     * Used during authentication and for permission checks.
     *
     * @param username the username
     * @return an Optional containing the user if found
     */
    Optional<User> findByUsername(String username);

    /**
     * Checks if a user exists with the given username.
     * Useful for registration validation.
     *
     * @param username the username
     * @return true if a user with that username exists
     */
    boolean existsByUsername(String username);

    /**
     * Retrieves all users currently subscribed to a specific plan.
     *
     * @param planType the plan type (FREE, BASIC, PREMIUM)
     * @return list of users with that active plan
     */
    List<User> findByActivePlan(PlanType planType);

    /**
     * Updates the session limit count for a specific user.
     * This is typically called when a user upgrades/downgrades their plan.
     *
     * @param userId   the ID of the user
     * @param newLimit the new maximum number of concurrent sessions
     * @return the number of updated rows (should be 1)
     */
    @Modifying
    @Transactional
    @Query("UPDATE User u SET u.sessionLimitCount = :newLimit WHERE u.id = :userId")
    int updateSessionLimit(@Param("userId") Long userId, @Param("newLimit") int newLimit);

    /**
     * Updates the active plan for a user.
     * This changes the permissions they have.
     *
     * @param userId  the ID of the user
     * @param newPlan the new plan (FREE, BASIC, PREMIUM)
     * @return the number of updated rows
     */
    @Modifying
    @Transactional
    @Query("UPDATE User u SET u.activePlan = :newPlan WHERE u.id = :userId")
    int updatePlan(@Param("userId") Long userId, @Param("newPlan") PlanType newPlan);
}
