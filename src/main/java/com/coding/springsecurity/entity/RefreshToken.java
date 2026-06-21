package com.coding.springsecurity.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;

@Entity
@Table(
        name = "refresh_tokens",
        uniqueConstraints = {
                @UniqueConstraint(columnNames = "token")   // enforce uniqueness of token string
        },
        indexes = {
                @Index(name = "idx_token", columnList = "token"),            // fast lookup by token
                @Index(name = "idx_user_id", columnList = "user_id"),       // for counting sessions per user
                @Index(name = "idx_created_at", columnList = "created_at")  // for finding oldest token
        }
)
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "token", nullable = false, unique = true, length = 36)
    private String token;   // typically a UUID string

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "expiry_date", nullable = false)
    private Instant expiryDate;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /**
     * Checks if this refresh token is expired.
     * @return true if the current time is after the expiry date
     */
    public boolean isExpired() {
        return Instant.now().isAfter(expiryDate);
    }
}
