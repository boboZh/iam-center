package com.iam.admin.bff;

import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.Semaphore;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.stereotype.Component;

/** 仅回到当前应用的监听端口，走完整安全链。禁止使用浏览器的 Host、代理、Cookie 或重定向。 */
@Component
final class BffTransport {
    private final ApplicationContext application;
    private final String loopback;
    private final Semaphore slots;
    private final HttpClient http = HttpClient.newBuilder().proxy(ProxySelector.of(null))
            .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(2)).build();

    BffTransport(ApplicationContext application, ServerProperties server) {
        this.application = application;
        this.loopback = server.getSsl() != null && server.getSsl().isEnabled() ? "https://127.0.0.1:" : "http://127.0.0.1:";
        // 为同一容器中的上游请求保留线程，避免所有线程都在等待回环调用。
        this.slots = new Semaphore(Math.max(1, server.getTomcat().getThreads().getMax() / 3));
    }

    HttpResponse<byte[]> send(String path, HttpRequest.Builder builder) {
        if (!(application instanceof ServletWebServerApplicationContext server) || server.getWebServer() == null) {
            throw unavailable();
        }
        if (!slots.tryAcquire()) throw unavailable();
        try {
            var uri = URI.create(loopback + server.getWebServer().getPort() + server.getServletContext().getContextPath() + path);
            return http.send(builder.uri(uri).timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (IOException failure) {
            throw unavailable();
        } finally {
            slots.release();
        }
    }

    static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
