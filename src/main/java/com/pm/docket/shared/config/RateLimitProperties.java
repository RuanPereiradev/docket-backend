package com.pm.docket.shared.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Data
@Component
@ConfigurationProperties(prefix = "rate-limit")
public class RateLimitProperties {
    private boolean enabled = true;
    private List<Rule> rules = new ArrayList<>();

    @Data
    public static class Rule {
        private String path;
        private int maxRequests;
        private int windowSeconds;
    }

}