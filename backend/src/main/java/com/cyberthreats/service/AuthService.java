package com.cyberthreats.service;

import com.cyberthreats.dto.AuthDtos.*;
import com.cyberthreats.model.User;
import com.cyberthreats.repository.UserRepository;
import com.cyberthreats.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final ActivityLogService activityLogService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AuthenticationManager authenticationManager,
            ActivityLogService activityLogService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.authenticationManager = authenticationManager;
        this.activityLogService = activityLogService;
    }

    @Transactional
    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByUsernameIgnoreCase(request.username().trim())) {
            throw new IllegalStateException("Username already exists");
        }
        if (userRepository.existsByEmailIgnoreCase(request.email().trim())) {
            throw new IllegalStateException("Email is already registered");
        }

        // First registered account becomes ADMIN so no hardcoded admin password is needed
        boolean isFirstUser = userRepository.count() == 0;

        User user = new User();
        user.setUsername(request.username().trim());
        user.setEmail(request.email().trim().toLowerCase());
        user.setFullName(request.fullName().trim());
        user.setPasswordHash(passwordEncoder.encode(request.password()));
        user.setRole(isFirstUser ? User.Role.ADMIN : User.Role.ANALYST);
        user.setEnabled(true);
        user.setLastLoginAt(Instant.now());

        User saved = userRepository.save(user);
        activityLogService.log(saved.getUsername(), "USER_REGISTERED", "AUTH",
                "Registered account with role " + saved.getRole().name());

        String token = jwtService.generateToken(saved);
        return new AuthResponse(token, UserDto.from(saved));
    }

    @Transactional
    public AuthResponse login(LoginRequest request) {
        String username = request.username().trim();
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, request.password())
        );

        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        user.setLastLoginAt(Instant.now());
        User saved = userRepository.save(user);

        activityLogService.log(saved.getUsername(), "USER_LOGIN", "AUTH", "Authenticated via JWT");
        String token = jwtService.generateToken(saved);
        return new AuthResponse(token, UserDto.from(saved));
    }

    public UserDto getCurrentUser(String username) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        return UserDto.from(user);
    }

    public void logout(String username) {
        activityLogService.log(username, "USER_LOGOUT", "AUTH", "User logged out");
    }
}
