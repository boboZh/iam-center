package com.iam.admin;

import java.util.Map;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.GuardOperations;
import com.iam.token.OutboxOperations;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/auth-state")
class GuardController {
    static final String RETRY = GuardController.class.getName() + ".retry";
    static final String RECOVERY = GuardController.class.getName() + ".recovery";

    record Recovery(AuthStateKey key, UUID operation) {}

    static UUID tenantId(String name) {
        String[] parts = name.split(":");
        return switch (parts[1]) {
            case "tenant", "entitlement" -> UUID.fromString(parts[2]);
            case "membership" -> UUID.fromString(parts[3]);
            default -> null;
        };
    }

    private final GuardOperations guards;
    private final OutboxOperations outbox;

    GuardController(GuardOperations guards, OutboxOperations outbox) {
        this.outbox = outbox;
        this.guards = guards;
    }

    @GetMapping("/guards")
    GuardOperations.Page list(@RequestParam(defaultValue = "1") long page,
                              @RequestParam(defaultValue = "20") int size) {
        try {
            return guards.list(page, size);
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    @PostMapping("/guards/recover")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void recover(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        if (body.size() != 2 || !(body.get("state_key") instanceof String name)
                || !(body.get("operation_id") instanceof String id)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        AuthStateKey key;
        UUID operation;
        try {
            key = new AuthStateKey(name);
            operation = UUID.fromString(id);
        } catch (IllegalArgumentException ex) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (!operation.toString().equals(id)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        request.setAttribute(RECOVERY, new Recovery(key, operation));
        try {
            guards.recover(key, operation);
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    @GetMapping("/outbox")
    OutboxOperations.Page listOutbox(@RequestParam(defaultValue = "1") long page,
                                     @RequestParam(defaultValue = "20") int size) {
        try {
            return outbox.list(page, size);
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    @PostMapping("/outbox/retry")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void retry(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        if (body.size() != 1 || !(body.get("state_key") instanceof String name)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        OutboxOperations.validateKey(name);
        request.setAttribute(RETRY, name);
        try {
            outbox.retry(name);
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
