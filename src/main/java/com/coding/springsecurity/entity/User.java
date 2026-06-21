package com.coding.springsecurity.entity;

import com.coding.springsecurity.constants.PlanType;
import jakarta.persistence.*;

import com.coding.springsecurity.constants.PlanType;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Collection;
import java.util.Collections;

@Entity
@Table(name = "users",
        uniqueConstraints = @UniqueConstraint(columnNames = "username"))
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "username", nullable = false, unique = true, length = 50)
    private String username;

    @Column(name = "password", nullable = false)
    private String password;  // stored as BCrypt hash

    @Column(name = "session_limit_count", nullable = false)
    @Builder.Default
    private int sessionLimitCount = 1;  // default value, will be overridden based on plan

    @Enumerated(EnumType.STRING)
    @Column(name = "active_plan", nullable = false, length = 20)
    @Builder.Default
    private PlanType activePlan = PlanType.FREE;

    /**
     * Utility method to get the session limit that corresponds to a given plan.
     * This can also be placed in a separate configuration class, but it's convenient here.
     *
     * @param plan the subscription plan
     * @return the maximum number of concurrent sessions allowed
     */
    public static int getSessionLimitForPlan(PlanType plan) {
        return switch (plan) {
            case FREE -> 1;
            case BASIC -> 3;
            case PREMIUM -> 5;
        };
    }

    /**
     * Updates the plan and automatically adjusts the session limit.
     * Useful when upgrading/downgrading a user.
     */
    public void setActivePlanAndUpdateLimit(PlanType newPlan) {
        this.activePlan = newPlan;
        this.sessionLimitCount = getSessionLimitForPlan(newPlan);
    }
}
