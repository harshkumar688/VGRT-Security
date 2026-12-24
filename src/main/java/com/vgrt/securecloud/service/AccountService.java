package com.vgrt.securecloud.service;

import com.vgrt.securecloud.entity.UserAccount;
import com.vgrt.securecloud.repository.UserAccountRepository;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final UserAccountRepository users;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final EmailService emailService;

    public record OtpDispatchResult(boolean sentByEmail, String demoOtp) {}

    public AccountService(UserAccountRepository users, PasswordEncoder encoder, AuditService audit, EmailService emailService) {
        this.users = users; this.encoder = encoder; this.audit = audit; this.emailService = emailService;
    }

    private String generateOtp() {
        return String.format("%06d", RANDOM.nextInt(1_000_000));
    }

    @Transactional
    public OtpDispatchResult register(String emailOrUsername, String password) {
        String normalized = emailOrUsername == null ? "" : emailOrUsername.trim().toLowerCase(Locale.ROOT);
        boolean isEmail = normalized.matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$") && normalized.length() <= 80;
        boolean isUser = normalized.matches("[a-z0-9][a-z0-9._-]{2,39}");
        if (!isEmail && !isUser) {
            throw new IllegalArgumentException("Enter a valid email address (or 3–40 character username).");
        }
        if (password == null || password.length() < 12 || password.length() > 72) {
            throw new IllegalArgumentException("Password must be between 12 and 72 characters.");
        }
        if (users.existsByUsername(normalized)) {
            throw new IllegalArgumentException("That email or username is already registered.");
        }
        String otp = generateOtp();
        UserAccount account = new UserAccount(normalized, encoder.encode(password));
        account.setEmailVerified(false);
        account.setOtpHash(encoder.encode(otp));
        account.setOtpExpiresAt(Instant.now().plus(Duration.ofMinutes(10)));
        users.save(account);
        boolean sent = emailService.sendOtpEmail(normalized, otp);
        audit.record(normalized, "REGISTRATION", null, "SUCCESS",
                sent ? "Account created; OTP emailed" : "Account created; OTP pending (SMTP not configured)");
        if (!sent) {
            System.out.println("[V-GRT OTP] Verification OTP for " + normalized + ": " + otp);
        }
        return new OtpDispatchResult(sent, sent ? null : otp);
    }

    @Transactional
    public void verifyOtp(String emailOrUsername, String otp) {
        String normalized = emailOrUsername == null ? "" : emailOrUsername.trim().toLowerCase(Locale.ROOT);
        String cleanOtp = otp == null ? "" : otp.trim();
        UserAccount account = users.findByUsername(normalized)
                .orElseThrow(() -> new IllegalArgumentException("Account not found."));
        if (account.isEmailVerified()) {
            return;
        }
        if (account.getOtpHash() == null || account.getOtpExpiresAt() == null
                || Instant.now().isAfter(account.getOtpExpiresAt())) {
            audit.record(normalized, "EMAIL_OTP_VERIFY", null, "FAILURE", "OTP expired");
            throw new IllegalArgumentException("OTP has expired. Please request a new OTP.");
        }
        if (!encoder.matches(cleanOtp, account.getOtpHash())) {
            audit.record(normalized, "EMAIL_OTP_VERIFY", null, "FAILURE", "Invalid OTP entered");
            throw new IllegalArgumentException("Invalid OTP. Please check the 6-digit code and try again.");
        }
        account.setEmailVerified(true);
        account.setOtpHash(null);
        account.setOtpExpiresAt(null);
        users.save(account);
        audit.record(normalized, "EMAIL_OTP_VERIFY", null, "SUCCESS", "Email verified via OTP");
    }

    @Transactional
    public OtpDispatchResult resendOtp(String emailOrUsername) {
        String normalized = emailOrUsername == null ? "" : emailOrUsername.trim().toLowerCase(Locale.ROOT);
        UserAccount account = users.findByUsername(normalized)
                .orElseThrow(() -> new IllegalArgumentException("Account not found."));
        if (account.isEmailVerified()) {
            throw new IllegalArgumentException("This email is already verified. Please sign in.");
        }
        String otp = generateOtp();
        account.setOtpHash(encoder.encode(otp));
        account.setOtpExpiresAt(Instant.now().plus(Duration.ofMinutes(10)));
        users.save(account);
        boolean sent = emailService.sendOtpEmail(normalized, otp);
        audit.record(normalized, "EMAIL_OTP_RESEND", null, "SUCCESS",
                sent ? "New OTP emailed" : "New OTP issued (SMTP not configured)");
        if (!sent) {
            System.out.println("[V-GRT OTP] Resent OTP for " + normalized + ": " + otp);
        }
        return new OtpDispatchResult(sent, sent ? null : otp);
    }
}
