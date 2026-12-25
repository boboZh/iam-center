package com.iam.auth;

import java.awt.BorderLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

import com.iam.common.SessionDigest;
import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

/** 仅供人工验收。默认不匹配 Surefire/Failsafe，另需显式开关和本机交互确认。 */
@EnabledIfSystemProperty(named = "iam.sms.live", matches = "true")
@ActiveProfiles("sms-live")
@TestPropertySource(properties = {"server.address=127.0.0.1", "IAM_SMS_ALIYUN_ENABLED=true"})
class AliyunSmsLiveCheck extends WebAuthFixture {
    @Autowired SmsGateway gateway;
    private long nextSend;

    @DynamicPropertySource
    static void smsSettings(DynamicPropertyRegistry registry) throws Exception {
        var settings = new Properties();
        try (var reader = Files.newBufferedReader(Path.of("../.env"), StandardCharsets.UTF_8)) {
            settings.load(reader);
        }
        for (String key : List.of("ENDPOINT", "ACCESS_KEY_ID", "ACCESS_KEY_SECRET", "SIGN_NAME", "TEMPLATE_CODE")) {
            String name = "IAM_SMS_ALIYUN_" + key;
            registry.add(name, () -> settings.getProperty(name));
        }
    }

    @Test
    void verifyThroughPortal() throws Exception {
        assertThat(gateway).isInstanceOf(AliyunSmsGateway.class);
        String suffix = System.getProperty("iam.sms.liveSuffix", "");
        if (!suffix.matches("[0-9]{4}")) throw new IllegalArgumentException("请指定已授权号码的后四位");
        String number = prompt("真实短信联调 · 最多 4 条，可能计费",
                "请输入本人授权的完整手机号（尾号 " + suffix + "）。确认后开始发送，每条至少间隔 60 秒。", false);
        if (!number.matches("1[0-9]{10}") || !number.endsWith(suffix)) {
            throw new IllegalArgumentException("号码不匹配，未发送");
        }
        UUID tenant = tenantAdmin();
        String token = UUID.randomUUID().toString();
        var now = Timestamp.from(clock.instant());
        jdbc.update("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash,created_at,updated_at)
                VALUES (?,?,?,?,?,?)
                """, tenant, number, account, SessionDigest.hash(token), now, now);
        var visitor = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + PortalContextController.PATH))
                .header("X-Portal-Page", "invitation").build(), HttpResponse.BodyHandlers.ofString());
        String guest = cookie(visitor);
        String invitationCode = send("1/4 接受邀请", guest,
                Map.of("purpose", "ACCEPT_INVITATION", "invitation_token", token));
        var accepted = post("/api/invitations/accept", guest,
                Map.of("invitation_token", token, "code", invitationCode, "confirm", true));
        assertThat(accepted.statusCode()).isEqualTo(200);
        UUID person = jdbc.queryForObject("""
                SELECT a.account_id FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                WHERE a.phone=? AND a.password_hash IS NULL AND m.tenant_id=? AND m.iam_role='MEMBER'
                  AND i.status='ACCEPTED' AND i.accepted_account_id=a.account_id
                """, UUID.class, number, tenant);
        System.out.println("LIVE PASS ACCEPT_INVITATION");

        String session = cookie(accepted);
        String first = AccountPasswordPolicy.PERSONAL.generate();
        String setCode = send("2/4 首次设密", session, Map.of("purpose", "SET_PASSWORD"));
        assertThat(post("/api/auth/password/set", session, Map.of("code", setCode, "new_password", first))
                .statusCode()).isEqualTo(204);
        assertThat(login("business", number, first).statusCode()).isEqualTo(200);
        System.out.println("LIVE PASS SET_PASSWORD");

        String start = flows.start(parameters("business")).cookie();
        String loginCode = send("3/4 短信登录", start, Map.of("purpose", "LOGIN", "phone", number));
        var loggedIn = post("/api/auth/login/sms", start, Map.of("phone", number, "code", loginCode));
        assertThat(loggedIn.statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("""
                SELECT authentication_method FROM iam_sso_session WHERE session_hash=? AND account_id=?
                """, String.class, SessionDigest.hash(cookie(loggedIn)), person)).isEqualTo("SMS_CODE");
        System.out.println("LIVE PASS LOGIN");

        String reset = flows.start(parameters("business")).cookie();
        String newPassword = AccountPasswordPolicy.PERSONAL.generate();
        String resetCode = send("4/4 找回密码", reset, Map.of("purpose", "RESET_PASSWORD", "phone", number));
        assertThat(post("/api/auth/password/reset-by-sms", reset,
                Map.of("phone", number, "code", resetCode, "new_password", newPassword)).statusCode()).isEqualTo(204);
        assertThat(login("business", number, first).statusCode()).isEqualTo(401);
        assertThat(login("business", number, newPassword).statusCode()).isEqualTo(200);
        System.out.println("LIVE PASS RESET_PASSWORD");
    }

    private String send(String step, String cookie, Map<String, String> body) throws Exception {
        long wait = nextSend - System.nanoTime();
        if (wait > 0) TimeUnit.NANOSECONDS.sleep(wait);
        System.out.println("LIVE SEND " + step);
        var response = post("/api/auth/sms/send", cookie, body);
        assertThat(response.statusCode()).as(step).isEqualTo(204);
        nextSend = System.nanoTime() + TimeUnit.SECONDS.toNanos(62);
        System.out.println("LIVE ACCEPTED " + step);
        String code = prompt(step, "请输入本次收到的 6 位验证码。核验成功后自动等待下一次发送。", true);
        if (!code.matches("[0-9]{6}")) throw new IllegalArgumentException("验证码格式错误，联调已停止");
        return code;
    }

    private static String prompt(String title, String message, boolean hidden) throws Exception {
        var result = new AtomicReference<String>();
        SwingUtilities.invokeAndWait(() -> {
            var input = new JPasswordField(16);
            if (!hidden) input.setEchoChar((char) 0);
            var panel = new JPanel(new BorderLayout(0, 12));
            panel.add(new JLabel(message), BorderLayout.NORTH);
            panel.add(input, BorderLayout.CENTER);
            var pane = new JOptionPane(panel, JOptionPane.QUESTION_MESSAGE, JOptionPane.OK_CANCEL_OPTION);
            var window = pane.createDialog("IAM · " + title);
            window.setAlwaysOnTop(true);
            window.addWindowListener(new WindowAdapter() {
                @Override public void windowOpened(WindowEvent event) { input.requestFocusInWindow(); }
            });
            input.addActionListener(event -> pane.setValue(JOptionPane.OK_OPTION));
            var timer = new Timer(240_000, event -> window.dispose());
            timer.setRepeats(false);
            timer.start();
            try {
                window.setVisible(true);
                if (Integer.valueOf(JOptionPane.OK_OPTION).equals(pane.getValue())) {
                    result.set(new String(input.getPassword()).trim());
                }
            } finally {
                timer.stop();
                input.setText("");
                window.dispose();
            }
        });
        if (result.get() == null) throw new IllegalStateException("本机输入已取消或超时");
        return result.get();
    }
}
