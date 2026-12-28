package com.morgana.service.session;

/**
 * Platform clipboard abstraction used by {@link ClipboardService}.
 *
 * <p>Production uses the JavaFX system clipboard; tests use an in-memory fake.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public interface ClipboardAccess {

    /** Replaces the clipboard content with plain text. */
    void setText(String text);

    /**
     * Clears the clipboard only if it still holds {@code expected}; if the user has copied something
     * else in the meantime, that content is left alone. May be called from any thread.
     */
    void clearIfEquals(String expected);
}
