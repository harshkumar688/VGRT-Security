package com.vgrt.securecloud.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailService {
    private final JavaMailSender mailSender;
    private final String mailUsername;
    private final String mailPassword;
    private final String fromAddress;

    public EmailService(@Autowired(required = false) JavaMailSender mailSender,
                        @Value("${spring.mail.username:}") String mailUsername,
                        @Value("${spring.mail.password:}") String mailPassword,
                        @Value("${vgrt.mail.from:noreply@vgrt-security.local}") String fromAddress) {
        this.mailSender = mailSender;
        this.mailUsername = mailUsername;
        this.mailPassword = mailPassword;
        this.fromAddress = fromAddress;
    }

    public boolean sendOtpEmail(String toEmail, String otp) {
        if (mailSender == null || mailUsername == null || mailUsername.isBlank()
                || mailPassword == null || mailPassword.isBlank()) {
            return false;
        }
        if (toEmail == null || !toEmail.contains("@")) {
            return false;
        }
        try {
            SimpleMailMessage msg = new SimpleMailMessage();
            msg.setFrom(fromAddress);
            msg.setTo(toEmail);
            msg.setSubject("V-GRT Security — Your Verification OTP: " + otp);
            msg.setText("Your 6-digit verification code for V-GRT Secure Cloud is:\n\n"
                    + otp + "\n\n"
                    + "This code expires in 10 minutes. Do not share it with anyone.\n"
                    + "If you did not request this, you can safely ignore this email.");
            mailSender.send(msg);
            return true;
        } catch (Exception ex) {
            System.err.println("[V-GRT MAIL ERROR] Could not send OTP email to " + toEmail + ": " + ex.getMessage());
            return false;
        }
    }
}
