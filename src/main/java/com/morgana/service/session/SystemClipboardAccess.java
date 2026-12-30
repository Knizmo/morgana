package com.morgana.service.session;

import java.nio.ByteBuffer;
import javafx.application.Platform;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.DataFormat;

/**
 * {@link ClipboardAccess} backed by the JavaFX system clipboard.
 *
 * <p>Clipboard operations must run on the JavaFX thread. Clearing may be requested by an auto-lock
 * on another thread, so it is dispatched with {@link Platform#runLater} unless already on the FX
 * thread (important on application exit, where the JavaFX thread calls lock synchronously and a
 * later runLater might never run).
 *
 * <p>Windows clipboard history / cloud sync opt-out (#15): JavaFX passes custom
 * {@link DataFormat} identifiers to the platform clipboard, and OpenJFX's Windows implementation
 * registers arbitrary names through {@code RegisterClipboardFormat}. Setting the three Windows
 * formats below with a zero DWORD lets Windows skip the copied value in clipboard history (Win+V),
 * cloud clipboard sync and monitor processing. Confirmed by a clipboard round-trip test and by the
 * OpenJFX Windows clipboard source; see THREAT_MODEL §3.4.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
final class SystemClipboardAccess implements ClipboardAccess {

    static final DataFormat WINDOWS_EXCLUDE_MONITOR =
            new DataFormat("ExcludeClipboardContentFromMonitorProcessing");
    static final DataFormat WINDOWS_NO_HISTORY =
            new DataFormat("CanIncludeInClipboardHistory");
    static final DataFormat WINDOWS_NO_CLOUD =
            new DataFormat("CanUploadToCloudClipboard");

    @Override
    public void setText(String text) {
        Runnable put = () -> {
            ClipboardContent content = new ClipboardContent();
            content.putString(text);
            content.put(WINDOWS_EXCLUDE_MONITOR, ByteBuffer.wrap(new byte[4]));
            content.put(WINDOWS_NO_HISTORY, ByteBuffer.wrap(new byte[4]));
            content.put(WINDOWS_NO_CLOUD, ByteBuffer.wrap(new byte[4]));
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
