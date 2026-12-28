package com.morgana.service.importer;

/**
 * The file cannot be imported at all. The message is written for the user and never contains
 * anything from the file.
 */
public final class InvalidImportException extends Exception {

    private static final long serialVersionUID = 1L;

    public InvalidImportException(String message) {
        super(message);
    }
}
