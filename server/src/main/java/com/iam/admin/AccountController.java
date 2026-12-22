package com.iam.admin;

import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/accounts")
class AccountController {
    private final AccountService accounts;
    private final AccountAccessService access;
    private final SecurityAudit audit;
    private final SensitiveOperations sensitive;

    AccountController(AccountService accounts, AccountAccessService access, SecurityAudit audit,
                      SensitiveOperations sensitive) {
        this.accounts = accounts;
        this.access = access;
        this.audit = audit;
        this.sensitive = sensitive;
    }

    @GetMapping(produces = AdminJson.TYPE)
    ResponseEntity<AccountService.Page> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        return AdminJson.ok(audit.execute(user.actor(), null, "ACCOUNT_LIST", "iam_account",
                () -> accounts.list(page, size, keyword)));
    }

    @PostMapping(produces = AdminJson.TYPE)
    ResponseEntity<AccountService.Created> create(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestBody AdminInput input, HttpServletRequest request) {
        JsonNode body = input.body();
        AdminInput.fields(body, "phone", "display_name");
        String name = body.has("display_name") ? AdminInput.text(body, "display_name") : null;
        var created = accounts.createPersonal(user.platformOperator(), AdminInput.text(body, "phone"), name);
        CreationAudit.record(audit, request, user.actor(), null, "ACCOUNT_CREATE", created.account().accountId());
        return AdminJson.ok(created);
    }

    @PatchMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void rename(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID account = AdminInput.id(id);
        audit.execute(user.actor(), null, "ACCOUNT_RENAME", id, () -> {
            AdminInput.fields(body, "display_name");
            accounts.rename(user.platformOperator(), account, AdminInput.text(body, "display_name"));
            return null;
        });
    }

    @PutMapping("/{id}/status")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void status(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID account = AdminInput.id(id);
        audit.execute(user.actor(), null, "ACCOUNT_STATUS", id, () -> {
            AdminInput.fields(body, "status");
            return access.setStatus(user.platformOperator(), account, AdminInput.choice(body, "status", AccountAccessService.Status.class));
        });
    }

    @PutMapping("/{id}/platform-role")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void role(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID account = AdminInput.id(id);
        audit.execute(user.actor(), null, "ACCOUNT_PLATFORM_ROLE", id, () -> {
            AdminInput.fields(body, "platform_role");
            var role = body.path("platform_role").isNull() ? null
                    : AdminInput.choice(body, "platform_role", AccountAccessService.PlatformRole.class);
            return access.setPlatformRole(user.platformOperator(), account, role);
        });
    }

    record Reset(String initial_password, boolean must_change_password) {
        @Override
        public String toString() {
            return "Reset[redacted]";
        }
    }

    @PostMapping(value = "/{id}/reset-password", produces = AdminJson.TYPE)
    ResponseEntity<Reset> reset(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id,
                @RequestBody(required = false) JsonNode body) {
        UUID account = AdminInput.id(id);
        Reset reset = audit.execute(user.actor(), null, "ACCOUNT_RESET_PASSWORD", id, () -> {
            if (body != null) {
                throw AdminInput.invalid();
            }
            var result = access.resetPassword(user.platformOperator(), account);
            return new Reset(result.initialPassword(), result.mustChangePassword());
        });
        sensitive.passwordReset(user.actor(), account);
        return AdminJson.ok(reset);
    }

    @GetMapping(value = "/{id}/identities", produces = AdminJson.TYPE)
    ResponseEntity<List<AccountService.Identity>> identities(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id) {
        UUID account = AdminInput.id(id);
        return AdminJson.ok(audit.execute(user.actor(), null, "IDENTITY_LIST", id, () -> accounts.identities(account)));
    }

    @DeleteMapping("/{id}/identities/{binding}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void unbind(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @PathVariable String binding) {
        UUID account = AdminInput.id(id);
        UUID identity = AdminInput.id(binding);
        audit.execute(user.actor(), null, "IDENTITY_UNBIND", binding, () -> {
            accounts.unbind(user.platformOperator(), account, identity);
            return null;
        });
    }
}
