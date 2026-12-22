package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.canonical.Sha256;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A file read once: its text and the SHA-256 of exactly those bytes. Parsing the same bytes that
 * were hashed means the fingerprint in the audit log is the fingerprint of what is in force, even
 * if the file changes on disk a moment later.
 *
 * @param path the file that was read
 * @param text its contents, decoded as strict UTF-8
 * @param sha256 the SHA-256 of its bytes
 */
public record FileSnapshot(Path path, String text, String sha256) {

    /**
     * Reads a file.
     *
     * @throws IOException if it cannot be read or is not valid UTF-8
     */
    public static FileSnapshot read(Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IOException(path + " is not valid UTF-8", e);
        }
        return new FileSnapshot(path, text, Sha256.hex(bytes));
    }
}
