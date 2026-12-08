package mpmanager.str;

import android.util.Base64;

import java.nio.charset.StandardCharsets;

/**
 * Lightweight runtime string decoder lifted into DEX-encrypted APKs.
 */
public final class StrDec {

    private static final byte[] KEY = {
            0x4D, 0x50, 0x2D, 0x4D, 0x61, 0x6E, 0x61, 0x67,
            0x65, 0x72, 0x2D, 0x53, 0x74, 0x72, 0x4B, 0x31
    };

    private StrDec() {}

    public static String d(String encoded) {
        if (encoded == null || encoded.isEmpty()) return "";
        try {
            byte[] raw = Base64.decode(encoded, Base64.NO_WRAP);
            for (int i = 0; i < raw.length; i++) {
                raw[i] = (byte) (raw[i] ^ KEY[i % KEY.length] ^ (i & 0xFF));
            }
            return new String(raw, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return encoded;
        }
    }

    public static String encode(String plain) {
        if (plain == null) plain = "";
        byte[] raw = plain.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < raw.length; i++) {
            raw[i] = (byte) (raw[i] ^ KEY[i % KEY.length] ^ (i & 0xFF));
        }
        return Base64.encodeToString(raw, Base64.NO_WRAP);
    }
}
