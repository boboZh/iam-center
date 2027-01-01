package com.iam.org.query;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.org.query.NodeQueryService.Filter;
import com.iam.org.query.NodeQueryService.Scope;
import com.iam.org.query.NodeQueryService.Versions;

/** 游标只包含截止时间、最后一行 ID 和签名。上下文与查询条件由服务端重建。 */
final class NodeCursor {
    record Binding(Scope scope, Filter filter, Versions versions) {}

    private static final int POSITION_BYTES = 3 * Long.BYTES;
    private static final Duration LIFETIME = Duration.ofMinutes(5);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private final Clock clock;
    private final SecretKey key;

    NodeCursor(Clock clock) {
        this.clock = clock;
        // 隔离阶段仅进程内有效，重启后旧游标失效。
        try {
            key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException(failure);
        }
    }

    String issue(UUID id, Binding binding) {
        byte[] position = ByteBuffer.allocate(POSITION_BYTES)
                .putLong(clock.instant().plus(LIFETIME).getEpochSecond())
                .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
        return encode(position, binding);
    }

    UUID read(String token, Binding binding) {
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(token);
        } catch (IllegalArgumentException malformed) {
            throw new NodeQueryService.StaleCursor();
        }
        if (decoded.length != POSITION_BYTES + 32) throw new NodeQueryService.StaleCursor();
        byte[] position = java.util.Arrays.copyOf(decoded, POSITION_BYTES);
        var buffer = ByteBuffer.wrap(position);
        if (!MessageDigest.isEqual(encode(position, binding).getBytes(StandardCharsets.US_ASCII),
                token.getBytes(StandardCharsets.US_ASCII)) || buffer.getLong() <= clock.instant().getEpochSecond()) {
            throw new NodeQueryService.StaleCursor();
        }
        return new UUID(buffer.getLong(), buffer.getLong());
    }

    private String encode(byte[] position, Binding binding) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            mac.update("iam:org.read:listNodes:v1".getBytes(StandardCharsets.US_ASCII));
            mac.update(JSON.writeValueAsBytes(binding));
            byte[] signature = mac.doFinal(position);
            return ENCODER.encodeToString(ByteBuffer.allocate(POSITION_BYTES + signature.length)
                    .put(position).put(signature).array());
        } catch (GeneralSecurityException | JsonProcessingException failure) {
            throw new IllegalStateException(failure);
        }
    }
}
