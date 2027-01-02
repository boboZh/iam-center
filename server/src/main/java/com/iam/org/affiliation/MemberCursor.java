package com.iam.org.affiliation;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.org.query.NodeQueryService.StaleCursor;

/** 与节点游标使用独立的签名域。进程重启后要求重新查询，令牌不含查询词或姓名。 */
public final class MemberCursor<T> {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final Clock clock;
    private final SecretKey key;

    private final String purpose;

    public MemberCursor(Clock clock, String purpose) {
        this.purpose = purpose;
        this.clock = clock;
        try {
            key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public String issue(UUID id, T binding) {
        return encode(id, clock.instant().getEpochSecond() + 300, binding);
    }

    public UUID read(String cursor, T binding) {
        if (cursor.length() > 2048 || cursor.isBlank()) throw new StaleCursor();
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(cursor);
        } catch (IllegalArgumentException malformed) {
            throw new StaleCursor();
        }
        if (raw.length != 56) throw new StaleCursor();
        var bytes = ByteBuffer.wrap(raw);
        UUID id = new UUID(bytes.getLong(), bytes.getLong());
        long expires = bytes.getLong();
        if (expires <= clock.instant().getEpochSecond() || !MessageDigest.isEqual(
                encode(id, expires, binding).getBytes(StandardCharsets.US_ASCII),
                cursor.getBytes(StandardCharsets.US_ASCII))) throw new StaleCursor();
        return id;
    }

    private String encode(UUID id, long expires, T binding) {
        try {
            byte[] payload = ByteBuffer.allocate(24).putLong(id.getMostSignificantBits())
                    .putLong(id.getLeastSignificantBits()).putLong(expires).array();
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            mac.update(purpose.getBytes(StandardCharsets.US_ASCII));
            mac.update(JSON.writeValueAsBytes(binding));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    ByteBuffer.allocate(56).put(payload).put(mac.doFinal(payload)).array());
        } catch (GeneralSecurityException | JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
