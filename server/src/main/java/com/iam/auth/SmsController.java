package com.iam.auth;

import java.util.Set;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class SmsController {
    private final AccountAccessService accounts;
    private final InvitationFlow invitations;
    private final AuthJson json;
    private final PortalSession portal;
    private final PortalFlowStore flows;
    private final SmsVerificationService sms;

    SmsController(AuthJson json, PortalSession portal, PortalFlowStore flows, SmsVerificationService sms,
                  AccountAccessService accounts, InvitationFlow invitations) {
        this.invitations = invitations;
        this.accounts = accounts;
        this.json = json;
        this.portal = portal;
        this.flows = flows;
        this.sms = sms;
    }

    @PostMapping(path = "/api/auth/sms/send", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> send(HttpServletRequest request) {
        try {
            var body = json.read(request);
            switch (body.path("purpose").asText()) {
                case "LOGIN", "RESET_PASSWORD" -> {
                    AuthJson.fields(body, Set.of("purpose", "phone"));
                    var snapshot = flows.read(request, true, portal);
                    flows.businessLoginClient(snapshot);
                    var purpose = SmsPurpose.valueOf(body.get("purpose").textValue());
                    sms.send(new SmsContext(purpose, body.get("phone").textValue(),
                            SessionDigest.hash(snapshot.cookie()), null));
                }
                case "ACCEPT_INVITATION" -> {
                    AuthJson.fields(body, Set.of("purpose", "invitation_token"));
                    var visitor = invitations.visitor(request);
                    var invitation = invitations.lookup(body.get("invitation_token").textValue(), false);
                    sms.send(invitations.sms(visitor, invitation));
                }
                case "SET_PASSWORD" -> {
                    AuthJson.fields(body, Set.of("purpose"));
                    var identity = portal.authenticate(request);
                    portal.requireLive(identity);
                    String phone;
                    try {
                        phone = accounts.firstPasswordPhone(identity.account(), identity.version());
                    } catch (BusinessException denied) {
                        // 已设密时发码拒绝，设密操作本身才返回 409。
                        if (denied.code() == ErrorCode.RESOURCE_CONFLICT) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                        throw denied;
                    }
                    sms.send(new SmsContext(SmsPurpose.SET_PASSWORD, phone, identity.hash(), null));
                }
                default -> throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
