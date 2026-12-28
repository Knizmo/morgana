package com.morgana.service.importer;

/** The export files Morgana can read; the format is detected from the content, not the file name. */
public enum ImportFormat {
    BITWARDEN_JSON("Bitwarden (JSON)"),
    BITWARDEN_CSV("Bitwarden (CSV)"),
    PROTON_PASS_JSON("Proton Pass (JSON)"),
    PROTON_PASS_CSV("Proton Pass (CSV)"),
    CHROME_CSV("Chrome (CSV)"),
    FIREFOX_CSV("Firefox (CSV)");

    private final String label;

    ImportFormat(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
