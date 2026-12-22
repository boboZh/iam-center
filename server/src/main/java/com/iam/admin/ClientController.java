package com.iam.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.client.ClientService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/clients")
class ClientController {
    private final ClientService clients;

    ClientController(ClientService clients) {
        this.clients = clients;
    }

    @GetMapping(produces = AdminJson.TYPE)
    ResponseEntity<ClientService.Page> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        return AdminJson.ok(clients.list(user.actor(), page, size, keyword));
    }

    @PostMapping(produces = AdminJson.TYPE)
    ResponseEntity<ClientService.Registration> register(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestBody AdminInput input) {
        return AdminJson.ok(clients.register(user.actor(), input.body()));
    }

    @PutMapping("/{id}/status")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void status(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        AdminInput.fields(body, "status");
        clients.setStatus(user.actor(), id, AdminInput.choice(body, "status", ClientService.Status.class));
    }

    @PutMapping("/{id}/configuration")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void configure(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        clients.configure(user.actor(), id, input.body());
    }

    @PostMapping(value = "/{id}/rotate-secret", produces = AdminJson.TYPE)
    ResponseEntity<ClientService.Rotation> rotate(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id,
                                  @RequestBody(required = false) JsonNode body) {
        if (body != null) {
            throw AdminInput.invalid();
        }
        return AdminJson.ok(clients.rotateSecret(user.actor(), id));
    }
}
