package com.vgrt.securecloud.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.vgrt.securecloud.service.AccountService;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

@Controller
public class AccountController {
    private final AccountService accounts;
    public AccountController(AccountService accounts) { this.accounts = accounts; }

    @GetMapping("/register") public String form(Model model) { model.addAttribute("registration", new RegistrationForm()); return "register"; }

    @PostMapping("/register")
    public String register(@Valid @ModelAttribute("registration") RegistrationForm form, BindingResult errors, RedirectAttributes flash) {
        if (!errors.hasErrors()) {
            try {
                var result = accounts.register(form.username, form.password);
                flash.addFlashAttribute("pendingEmail", form.username.trim().toLowerCase(java.util.Locale.ROOT));
                if (result.sentByEmail()) {
                    flash.addFlashAttribute("info", "A 6-digit OTP has been sent to your email address. Check your inbox (and spam folder).");
                } else {
                    flash.addFlashAttribute("demoOtp", result.demoOtp());
                    flash.addFlashAttribute("info", "SMTP is not configured yet — showing your OTP below for testing.");
                }
                return "redirect:/verify-otp";
            } catch (IllegalArgumentException ex) { errors.reject("registration", ex.getMessage()); }
        }
        return "register";
    }

    @GetMapping("/verify-otp")
    public String verifyOtpForm(@RequestParam(value = "email", required = false) String email, Model model) {
        if (email != null && !model.containsAttribute("pendingEmail")) {
            model.addAttribute("pendingEmail", email.trim().toLowerCase(java.util.Locale.ROOT));
        }
        return "verify-otp";
    }

    @PostMapping("/verify-otp")
    public String verifyOtp(@RequestParam("email") String email,
                            @RequestParam("otp") String otp,
                            RedirectAttributes flash) {
        try {
            accounts.verifyOtp(email, otp);
            flash.addFlashAttribute("success", "Email verified successfully! You can now sign in with your email and password.");
            return "redirect:/login";
        } catch (IllegalArgumentException ex) {
            flash.addFlashAttribute("pendingEmail", email.trim().toLowerCase(java.util.Locale.ROOT));
            flash.addFlashAttribute("error", ex.getMessage());
            return "redirect:/verify-otp";
        }
    }

    @PostMapping("/verify-otp/resend")
    public String resendOtp(@RequestParam("email") String email, RedirectAttributes flash) {
        try {
            var result = accounts.resendOtp(email);
            flash.addFlashAttribute("pendingEmail", email.trim().toLowerCase(java.util.Locale.ROOT));
            if (result.sentByEmail()) {
                flash.addFlashAttribute("info", "A new 6-digit OTP has been sent to your email address.");
            } else {
                flash.addFlashAttribute("demoOtp", result.demoOtp());
                flash.addFlashAttribute("info", "SMTP is not configured yet — showing your new OTP below for testing.");
            }
        } catch (IllegalArgumentException ex) {
            flash.addFlashAttribute("pendingEmail", email.trim().toLowerCase(java.util.Locale.ROOT));
            flash.addFlashAttribute("error", ex.getMessage());
        }
        return "redirect:/verify-otp";
    }

    public static class RegistrationForm {
        @NotBlank @Size(max = 80) public String username;
        @NotBlank @Size(min = 12, max = 72) public String password;

        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
    }
}
