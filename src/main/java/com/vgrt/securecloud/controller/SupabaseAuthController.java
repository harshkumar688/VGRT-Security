package com.vgrt.securecloud.controller;

import com.vgrt.securecloud.entity.UserAccount;
import com.vgrt.securecloud.repository.UserAccountRepository;
import com.vgrt.securecloud.service.AuditService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
public class SupabaseAuthController {
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\"email\"\\s*:\\s*\"([^\"]+)\"");

    private final String supabaseUrl;
    private final String supabaseAnonKey;
    private final UserAccountRepository users;
    private final PasswordEncoder encoder;
    private final AuditService audit;
    private final HttpClient httpClient = HttpClient.newHttpClient();

    public SupabaseAuthController(@Value("${vgrt.supabase.url}") String supabaseUrl,
                                  @Value("${vgrt.supabase.anon-key}") String supabaseAnonKey,
                                  UserAccountRepository users,
                                  PasswordEncoder encoder,
                                  AuditService audit) {
        this.supabaseUrl = supabaseUrl;
        this.supabaseAnonKey = supabaseAnonKey;
        this.users = users;
        this.encoder = encoder;
        this.audit = audit;
    }

    @GetMapping("/auth/supabase/google")
    public String startGoogleOAuth(HttpServletRequest request) {
        String baseUrl = request.getScheme() + "://" + request.getServerName()
                + ((request.getServerPort() == 80 || request.getServerPort() == 443) ? "" : ":" + request.getServerPort());
        String redirectTo = baseUrl + "/auth/supabase/callback";
        String target = supabaseUrl + "/auth/v1/authorize?provider=google&redirect_to="
                + java.net.URLEncoder.encode(redirectTo, java.nio.charset.StandardCharsets.UTF_8);
        return "redirect:" + target;
    }

    @GetMapping("/auth/supabase/callback")
    public String callbackPage() {
        return "supabase-callback";
    }

    @PostMapping("/auth/supabase/session")
    @ResponseBody
    public ResponseEntity<Map<String, String>> establishSession(@RequestBody Map<String, String> body,
                                                                HttpServletRequest request) {
        String accessToken = body.get("accessToken");
        if (accessToken == null || accessToken.isBlank()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", "Missing Supabase access token."));
        }
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(supabaseUrl + "/auth/v1/user"))
                    .header("Authorization", "Bearer " + accessToken)
                    .header("apikey", supabaseAnonKey)
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                audit.record("anonymous", "SUPABASE_LOGIN", null, "DENIED",
                        "Invalid Supabase token (HTTP " + resp.statusCode() + ")");
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Supabase token verification failed."));
            }
            Matcher matcher = EMAIL_PATTERN.matcher(resp.body());
            if (!matcher.find()) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "No verified email returned by Supabase."));
            }
            String email = matcher.group(1).trim().toLowerCase(Locale.ROOT);
            UserAccount account = users.findByUsername(email).orElseGet(() -> {
                UserAccount created = new UserAccount(email, encoder.encode(UUID.randomUUID().toString() + "A1!"));
                created.setEmailVerified(true);
                return users.save(created);
            });
            if (!account.isEmailVerified()) {
                account.setEmailVerified(true);
                users.save(account);
            }
            var auth = new UsernamePasswordAuthenticationToken(
                    account.getUsername(),
                    null,
                    List.of(new SimpleGrantedAuthority("ROLE_" + account.getRole()))
            );
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(auth);
            SecurityContextHolder.setContext(context);
            HttpSession session = request.getSession(true);
            session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
            audit.record(account.getUsername(), "SUPABASE_LOGIN", null, "SUCCESS",
                    "Authenticated via Supabase Auth");
            return ResponseEntity.ok(Map.of("redirect", "/dashboard"));
        } catch (Exception ex) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("error", "Authentication error: " + ex.getMessage()));
        }
    }
}
