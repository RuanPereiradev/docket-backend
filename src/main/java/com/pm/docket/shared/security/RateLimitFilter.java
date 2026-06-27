package com.pm.docket.shared.security;

import com.pm.docket.shared.RateLimitingService;
import com.pm.docket.shared.config.RateLimitProperties;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import jakarta.servlet.FilterChain;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Slf4j
@Component
@RequiredArgsConstructor
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimitProperties properties;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !properties.isEnabled();
    }

    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String clienteIp = getClientIp(request);
        String path = request.getRequestURI();
        RateLimitProperties.Rule matchedRule = findRule(path);

        if (matchedRule == null) {
            filterChain.doFilter(request, response);
            return;
        }

        String key = clienteIp + ":" + matchedRule.getPath();
        Bucket bucket = buckets.computeIfAbsent(key, k -> createBucket(matchedRule));

        if (bucket.tryConsume(1)) {
            filterChain.doFilter(request, response);
        } else {
            log.warn("Rate limit reached for cliente IP " + clienteIp);

            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());

            response.setContentType(MediaType.APPLICATION_JSON_VALUE);

            response.getWriter().write("{\"error\":\"TOO_MANY_REQUESTS\"}");
        }
    }

    private RateLimitProperties.Rule findRule(String path) {
        RateLimitProperties.Rule bestMatch = null;
        for (RateLimitProperties.Rule rule : properties.getRules()) {
            if (pathMatches(rule.getPath(), path)) {
                if (bestMatch == null || rule.getPath().length() > bestMatch.getPath().length()) {
                    bestMatch = rule;
                }
            }
        }
        return bestMatch;

    }

    public boolean pathMatches(String pattern, String path) {
        if(pattern.endsWith("/**")){
            String prefix = pattern.substring(0, pattern.length() - 3);

            return path.startsWith(prefix);
        }
        return path.equals(pattern);
    }
    public Bucket createBucket(RateLimitProperties.Rule rule) {
        Bandwidth bandwidth = Bandwidth.classic(
                rule.getMaxRequests(),

                Refill.intervally(
                rule.getMaxRequests(),
                Duration.ofSeconds(rule.getWindowSeconds())
            )
        );
        return Bucket.builder().addLimit(bandwidth).build();
    }

    private String getClientIp(HttpServletRequest request) {
        String xFowarded = request.getHeader("x-forwarded-for");

        if(xFowarded != null && !xFowarded.isEmpty()){
            return xFowarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}