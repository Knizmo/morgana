package com.morgana.ui.common;

/** Every screen the shell can show, with its title and the FXML file that defines it. */
public enum Route {

    UNLOCK("Unlock", "/com/morgana/ui/auth/unlock.fxml"),
    VAULT("Vault", "/com/morgana/ui/vault/vault.fxml"),
    DASHBOARD("Security Health", "/com/morgana/ui/dashboard/dashboard.fxml"),
    AUDIT_LOG("Audit Log", "/com/morgana/ui/auditlog/audit-log.fxml"),
    SETTINGS("Settings", "/com/morgana/ui/settings/settings.fxml"),
    IMPORT("Import", "/com/morgana/ui/importer/import.fxml");

    private final String title;
    private final String fxmlPath;

    Route(String title, String fxmlPath) {
        this.title = title;
        this.fxmlPath = fxmlPath;
    }

    public String title() {
        return title;
    }

    public String fxmlPath() {
        return fxmlPath;
    }
}
