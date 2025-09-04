package com.project.demo.service;

import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class LoginAttemptService {

    private static final int MAX_ATTEMPT = 5;
    private static final long BLOCK_TIME = 10 * 60 * 1000; // 10 minutes in ms

    private final Map<String, Integer> attemptsCache = new ConcurrentHashMap<>();
    private final Map<String, Long> blockTimeCache = new ConcurrentHashMap<>();

    public void loginSucceeded(String username) {
        attemptsCache.remove(username);
        blockTimeCache.remove(username);
    }

    public void loginFailed(String username) {
        int attempts = attemptsCache.getOrDefault(username, 0);
        attempts++;
        attemptsCache.put(username, attempts);

        if (attempts >= MAX_ATTEMPT) {
            blockTimeCache.put(username, System.currentTimeMillis() + BLOCK_TIME);
        }
    }

    public boolean isBlocked(String username) {
        if (!blockTimeCache.containsKey(username)) {
            return false;
        }
        long unblockTime = blockTimeCache.get(username);
        if (System.currentTimeMillis() > unblockTime) {
            // Unblock user after 10 minutes
            blockTimeCache.remove(username);
            attemptsCache.remove(username);
            return false;
        }
        return true;
    }
}
