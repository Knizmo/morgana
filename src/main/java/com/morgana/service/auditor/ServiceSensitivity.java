package com.morgana.service.auditor;

import com.morgana.model.Category;
import java.util.List;
import java.util.Locale;

/**
 * Infers how sensitive an account is, in memory, from its decrypted service name and category.
 *
 * <p>Sensitivity is deliberately never stored (docs/CRYPTO_DESIGN.md Decision 4): a stolen database
 * must not reveal which accounts matter most. The auditor derives it only while the vault is
 * unlocked, from the already-decrypted service name, and uses it to weight the risk score so that a
 * weak banking password outranks an equally weak entertainment one.
 */
final class ServiceSensitivity {

    private ServiceSensitivity() {
    }

    private static final List<String> BANKING = List.of(
            "bank", "paypal", "wallet", "crypto", "coinbase", "binance", "visa", "mastercard",
            "amex", "finance", "invest", "fidelity", "venmo", "revolut", "chase");
    private static final List<String> EMAIL = List.of(
            "gmail", "outlook", "proton", "yahoo", "icloud", "fastmail", "mail");
    private static final List<String> SOCIAL = List.of(
            "facebook", "instagram", "twitter", "tiktok", "linkedin", "snapchat", "reddit", "discord");
    private static final List<String> ENTERTAINMENT = List.of(
            "netflix", "spotify", "hulu", "steam", "twitch", "disney", "game", "xbox", "playstation");

    /**
     * @return a multiplier applied to the risk score: 2.0 (banking) down to 1.0 (entertainment),
     *         with 1.2 for unrecognised services (conservative) and a floor of 1.8 for cards and
     *         API keys whatever the name.
     */
    static double multiplier(String serviceName, Category category) {
        String name = serviceName == null ? "" : serviceName.toLowerCase(Locale.ROOT);
        double weight;
        if (containsAny(name, BANKING)) {
            weight = 2.0;
        } else if (containsAny(name, EMAIL)) {
            weight = 1.8; // email is the recovery root for everything else
        } else if (containsAny(name, SOCIAL)) {
            weight = 1.3;
        } else if (containsAny(name, ENTERTAINMENT)) {
            weight = 1.0;
        } else {
            weight = 1.2; // unknown: treat as moderately sensitive rather than low
        }
        if (category == Category.CARD || category == Category.API_KEY) {
            weight = Math.max(weight, 1.8);
        }
        return weight;
    }

    private static boolean containsAny(String name, List<String> keywords) {
        return keywords.stream().anyMatch(name::contains);
    }
}
