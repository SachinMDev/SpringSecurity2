package com.coding.springsecurity.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/subscription")
public class SubscriptionController {

    @GetMapping("/free")
    @PreAuthorize("hasAnyRole('USER') and @planChecker.hasPlan(authentication, 'FREE')")
    public String freeContent() {
        return "Free content available to FREE plan users.";
    }

    @GetMapping("/basic")
    @PreAuthorize("hasAnyRole('USER') and @planChecker.hasPlan(authentication, 'BASIC')")
    public String basicContent() {
        return "Basic content available to BASIC and PREMIUM users.";
    }

    @GetMapping("/premium")
    @PreAuthorize("hasAnyRole('USER') and @planChecker.hasPlan(authentication, 'PREMIUM')")
    public String premiumContent() {
        return "Premium content only for PREMIUM users.";
    }

    // Alternatively, allow multiple plans:
    @GetMapping("/basic-or-premium")
    @PreAuthorize("hasAnyRole('USER') and @planChecker.hasAnyPlan(authentication, 'BASIC', 'PREMIUM')")
    public String basicOrPremium() {
        return "Content for BASIC and PREMIUM.";
    }
}