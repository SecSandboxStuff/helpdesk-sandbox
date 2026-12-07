package com.secsandbox.helpdesk;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@SpringBootApplication
@EnableMethodSecurity(securedEnabled = true)
public class HelpdeskApplication {

    public static void main(String[] args) {
        SpringApplication.run(HelpdeskApplication.class, args);
    }
}
// dev scan trigger 2026-12-02 MSG-636 evidence
// dev scan trigger 2026-12-02 multiModel flag check
// dev scan trigger 2026-12-02 baseline: proxy on, multiModelConfig off
// dev scan trigger 2026-12-02 stage 4: multiModelConfig on, reasoning.db off

