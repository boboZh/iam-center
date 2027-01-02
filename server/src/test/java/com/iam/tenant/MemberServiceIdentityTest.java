package com.iam.tenant;

import java.security.MessageDigest;
import java.security.cert.CertificateExpiredException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.tenant.MemberServiceIdentity.Registration;
import com.iam.tenant.MemberServiceIdentity.Settings;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class MemberServiceIdentityTest {
    private final Clock clock = Clock.fixed(Instant.EPOCH, ZoneOffset.UTC);
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final X509Certificate leaf = mock(X509Certificate.class);
    private Registration service;
    private MemberServiceIdentity identity;

    @BeforeEach
    void setup() throws Exception {
        byte[] der = {42};
        when(leaf.getEncoded()).thenReturn(der);
        var hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        service = new Registration("form-api", "FORM", hash, List.of("10.0.1.0/24"));
        identity = new MemberServiceIdentity(new Settings(List.of(service), List.of()), clock);
        request.setSecure(true);
        request.setRemoteAddr("10.0.1.3");
        request.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[]{leaf});
        request.addHeader("X-Product-Code", "OTHER");
        request.addHeader("X-Forwarded-For", "10.0.1.3");
    }

    @Test
    void bindsProductAndChecksDirectPeer() {
        var caller = identity.authenticate(request);
        assertThat(caller.productCode()).isEqualTo("FORM");
        assertThat(caller.serviceId()).isEqualTo("form-api");
        caller.checkSource(request);
        request.setRemoteAddr("10.0.2.1");
        assertThatThrownBy(() -> caller.checkSource(request)).isInstanceOf(BusinessException.class)
                .hasMessage(ErrorCode.ACCESS_DENIED.name());
    }

    @Test
    void rejectsPlaintextAndHeaderCredentials() {
        request.setSecure(false);
        denied();
        request.setSecure(true);
        request.removeAttribute("jakarta.servlet.request.X509Certificate");
        request.addHeader("Authorization", "Bearer test");
        request.addHeader("X-Client-Cert", service.certificateSha256());
        denied();
    }

    @Test
    void rejectsUnregisteredOrExpiredPeer() throws Exception {
        when(leaf.getEncoded()).thenReturn(new byte[]{43});
        denied();
        when(leaf.getEncoded()).thenReturn(new byte[]{42});
        doThrow(new CertificateExpiredException()).when(leaf).checkValidity(Date.from(clock.instant()));
        denied();
    }

    @Test
    void workerMustMatchDirectSourceAndRevocationRemovesItsCertificate() {
        var worker = new Registration("store-worker", "FORM", service.certificateSha256(), service.sources());
        identity = new MemberServiceIdentity(new Settings(List.of(worker), List.of()), clock);
        var caller = identity.authenticate(request);
        caller.requireWechatWorker();
        request.setRemoteAddr("10.0.2.1");
        assertThatThrownBy(() -> caller.checkSource(request)).hasMessage("ACCESS_DENIED");
        request.setRemoteAddr("10.0.1.3");
        identity = new MemberServiceIdentity(new Settings(List.of(), List.of()), clock);
        denied();
    }

    @Test
    void publishersMustUseSeparateCertificatesAndApprovedSources() {
        assertThatIllegalArgumentException().isThrownBy(() ->
                new MemberServiceIdentity(new Settings(List.of(service), List.of(service)), clock));
        assertThatThrownBy(() -> identity.publisher(request)).hasMessage("ACCESS_DENIED");
        identity = new MemberServiceIdentity(new Settings(List.of(), List.of(service)), clock);
        denied();
        identity.publisher(request).checkSource(request);
        request.setRemoteAddr("192.0.2.5");
        assertThatThrownBy(() -> identity.publisher(request).checkSource(request)).hasMessage("ACCESS_DENIED");
    }

    private void denied() {
        assertThatThrownBy(() -> identity.authenticate(request)).isInstanceOf(BusinessException.class)
                .hasMessage(ErrorCode.INVALID_CREDENTIALS.name());
    }

    @Test
    void refusesAmbiguousOrIncompleteRegistration() {
        for (var invalid : List.of(service,
                new Registration("form-api", "OTHER", "0".repeat(64), service.sources()),
                new Registration("admin", "IAM_ADMIN", "0".repeat(64), service.sources()),
                new Registration("form2", "FORM", "0".repeat(64), List.of()))) {
            assertThatIllegalArgumentException().isThrownBy(() ->
                    new MemberServiceIdentity(new Settings(List.of(service, invalid), List.of()), clock));
        }
    }
}
