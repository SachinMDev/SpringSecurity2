package com.coding.springsecurity.service;



import com.coding.springsecurity.constants.PlanType;
import com.coding.springsecurity.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * Custom permission evaluator for plan-based access control.
 * Used with @PreAuthorize expressions like:
 *   @planChecker.hasPlan(authentication, 'BASIC')
 *   @planChecker.hasAnyPlan(authentication, 'BASIC', 'PREMIUM')
 */
@Slf4j
@Component("planChecker")
@RequiredArgsConstructor
public class PlanPermissionEvaluator {

    private final UserService userService;

    /**
     * Checks if the authenticated user has exactly the specified plan.
     *
     * @param authentication the Spring Security Authentication object
     * @param plan           the required plan name (e.g., "FREE", "BASIC", "PREMIUM")
     * @return true if the user has that plan, false otherwise
     */
    public boolean hasPlan(Authentication authentication, String plan) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }

        User user = getUserFromAuthentication(authentication);
        if (user == null) {
            return false;
        }

        boolean hasPlan = user.getActivePlan().name().equalsIgnoreCase(plan);
        log.debug("User {} has plan {}: {}", user.getUsername(), plan, hasPlan);
        return hasPlan;
    }

    /**
     * Checks if the authenticated user has at least one of the given plans.
     *
     * @param authentication the Spring Security Authentication object
     * @param plans          one or more plan names
     * @return true if the user's plan matches any of the provided plans
     */
    public boolean hasAnyPlan(Authentication authentication, String... plans) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }

        User user = getUserFromAuthentication(authentication);
        if (user == null) {
            return false;
        }

        for (String plan : plans) {
            if (user.getActivePlan().name().equalsIgnoreCase(plan)) {
                log.debug("User {} has one of the required plans: {}", user.getUsername(), plan);
                return true;
            }
        }
        return false;
    }

    /**
     * Checks if the authenticated user has at least the specified plan level.
     * Example: hasMinimumPlan(authentication, 'BASIC') returns true for BASIC and PREMIUM.
     *
     * @param authentication the Spring Security Authentication object
     * @param minPlan        the minimum plan required (e.g., "BASIC")
     * @return true if the user's plan is equal to or higher than the given plan
     */
    public boolean hasMinimumPlan(Authentication authentication, String minPlan) {
        if (authentication == null || !authentication.isAuthenticated()) {
            return false;
        }

        User user = getUserFromAuthentication(authentication);
        if (user == null) {
            return false;
        }

        PlanType userPlan = user.getActivePlan();
        PlanType requiredPlan = PlanType.valueOf(minPlan.toUpperCase());

        // Assuming order: FREE (0), BASIC (1), PREMIUM (2)
        boolean hasMinimum = userPlan.ordinal() >= requiredPlan.ordinal();
        log.debug("User {} has plan {} (min required {}): {}",
                user.getUsername(), userPlan, requiredPlan, hasMinimum);
        return hasMinimum;
    }

    /**
     * Helper method to extract the User entity from the Authentication object.
     * Relies on the fact that the principal is the username (String).
     *
     * @param authentication the Authentication object
     * @return the User entity, or null if not found
     */
    private User getUserFromAuthentication(Authentication authentication) {
        String username = authentication.getName();
        return userService.findByUsername(username)
                .orElse(null);
    }
}
