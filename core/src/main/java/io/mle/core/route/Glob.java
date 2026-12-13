package io.mle.core.route;

import java.util.regex.Pattern;

/**
 * Simple wildcard patterns for destination names and key ids: {@code **} matches anything,
 * {@code *} matches anything except {@code /}. Everything else is literal. So {@code ledger.*}
 * matches every topic starting with {@code ledger.}, and {@code https://cards.example.com/**}
 * matches every path on that host.
 */
final class Glob {

    private Glob() {
    }

    static Pattern compile(String glob) {
        if (glob == null || glob.isEmpty()) {
            throw new IllegalArgumentException("Empty pattern");
        }
        StringBuilder re = new StringBuilder();
        int literalStart = 0;
        for (int i = 0; i < glob.length(); i++) {
            if (glob.charAt(i) != '*') {
                continue;
            }
            if (i > literalStart) {
                re.append(Pattern.quote(glob.substring(literalStart, i)));
            }
            if (i + 1 < glob.length() && glob.charAt(i + 1) == '*') {
                re.append(".*");
                i++;
            } else {
                re.append("[^/]*");
            }
            literalStart = i + 1;
        }
        if (literalStart < glob.length()) {
            re.append(Pattern.quote(glob.substring(literalStart)));
        }
        return Pattern.compile(re.toString());
    }
}
