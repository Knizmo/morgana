package com.morgana.service.session;

import javafx.application.Platform;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;

/**
 * {@link ClipboardAccess} backed by the JavaFX system clipboard.
 *
 * <p>Clipboard operations must run on the JavaFX thread. Clearing may be requested by an auto-lock
 * on another thread, so it is dispatched with {@link Platform#runLater} unless already on the FX
 * thread (important on application exit, where the JavaFX thread calls lock synchronously and a
 * later runLater might never run).
 *
 * <p>Spike for #15: JavaFX can only write standard clipboard content types and cannot set the
 * Windows registered formats that keep content out of clipboard history / cloud sync
 * ({@code ExcludeClipboardContentFromMonitorProcessing}, {@code CanIncludeInClipboardHistory},
 * {@code CanUploadToCloudClipboard}). Doing so needs native calls; documented in THREAT_MODEL §3.3.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
final class SystemClipboardAccess implements ClipboardAccess {

    @Override
    public void setText(String text) {
        Runnable put = () -> {
            ClipboardContent content = new ClipboardContent();
            content.putString(text);
            Clipboard.getSystemClipboard().setContent(content);
        };
        runOnFxThread(put);
    }

    @Override
    public void clearIfEquals(String expected) {
        Runnable clear = () -> {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            if (clipboard.hasString() && expected.equals(clipboard.getString())) {
                clipboard.clear();
            }
        };
        runOnFxThread(clear);
    }

    private static void runOnFxThread(Runnable action) {
        if (Platform.isFxApplicationThread()) {
            action.run();
        } else {
            Platform.runLater(action);
        }
    }
}
