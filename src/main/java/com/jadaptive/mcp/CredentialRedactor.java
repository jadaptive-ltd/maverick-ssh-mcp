package com.jadaptive.mcp;

import com.google.re2j.Pattern;
import java.util.BitSet;
import java.util.Locale;
import java.util.function.Consumer;

/** Local best-effort masking for display. Never use the result to authorise execution. */
public final class CredentialRedactor {
    private CredentialRedactor() {}

    private static final String MASK = "[redacted]";
    private static final Pattern COLOR = Pattern.compile("\\x1b\\[[0-9;:]*m");
    private static final String DATABASE = "(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb|"
            + "redis(?:s)?|amqps?|mssql|sqlserver|cassandra|cockroachdb|oracle|sqlite|neo4j|bolt)"
            + "(?:\\+[a-z0-9_.-]+)?";
    private static final String URI_TEXT = "[^\\s<>\"']+";
    // Keep the full URI in capture 1. Commas and semicolons can separate hosts or parameters.
    private static final Pattern CONNECTION = Pattern.compile("(?i)\\b((?:jdbc:|r2dbc:|" + DATABASE
            + "://|[a-z][a-z0-9+.\\-]*://[^\\s/<>\"'?#@]+@)" + URI_TEXT + ")");
    // A scheme ending in ':' can otherwise be mistaken for an interactive prompt at a chunk boundary.
    private static final Pattern SCHEME_PREFIX = Pattern.compile("(?i)\\b(?:jdbc|r2dbc|https?|s?ftps?|ssh|"
            + DATABASE + "):$");
    private static final Pattern DSN = Pattern.compile("(?i)\\b((?:server|data source|host|driver|"
            + "defaultendpointsprotocol|accountname|user id|uid|database)\\s*=\\s*[^;\\r\\n]+;"
            + "\\s*[a-z][a-z0-9 _-]*\\s*=[^\\r\\n]*)");
    // Also cover libpq keyword strings, e.g. host=db port=5432 dbname=app user=app.
    private static final String PG_KEY = "(?:host(?:addr)?|port|dbname|user|password|sslmode|service)";
    private static final Pattern LIBPQ = Pattern.compile("(?i)\\b(" + PG_KEY
            + "\\s*=\\s*(?:'[^']*'|\\S+)\\s+" + PG_KEY + "\\s*=[^\\r\\n]*)");
    // Quoted connection settings can contain spaces, e.g. a JDBC database name.
    private static final Pattern SETTING = Pattern.compile("(?i)\\b(?:[a-z0-9_]+_)?(?:database_url|"
            + "connection_?string|mongo(?:db)?_uri|database_uri|db_url|db_uri|redis_url|dsn)"
            + "[\"']?\\s*[:=]\\s*(\"[^\"]*\"|'[^']*'|[^\\s\"']+)");
    private static final Pattern[] CONTEXT = {
        CONNECTION, DSN, LIBPQ, SETTING,
        Pattern.compile("(?i)\\b(?:[a-z0-9_.-]*[_\\-.])?(?:password|passwd|passphrase|pwd|token|"
                + "secret|credential[s]?|api[_-]?key|access[_-]?key|private[_-]?key|clientsecret|"
                + "accesstoken|refreshtoken|secret[_-]?key|auth[_-]?token)(?:[_-](?:key|id|value))?"
                + "[\"']?\\s*[:=]\\s*(\"(?:\\\\.|[^\"\\\\])*(?:\"|$)|'[^']*(?:'|$)|[^\\s,;]+)"),
        Pattern.compile("(?i)\\bbearer\\s+([a-z0-9._~+/=-]+)"),
        Pattern.compile("(?i)\\b(?:proxy-)?authorization[\"']?\\s*:\\s*[\"']?([^\"'\\r\\n]+)"),
        Pattern.compile("://[^\\s/@:]+:([^\\s/@]+)@"),
        Pattern.compile("(?i)\\b(sk-(?:proj-|svcacct-|ant-)?[a-z0-9_-]{24,}|glpat-[\\w.-]{20,})"),
        Pattern.compile("\\b(eyJ[\\w-]+\\.eyJ[\\w-]+\\.[\\w-]+)")
    };

    static final class Rule {
        private final Pattern pattern;
        private final double threshold;
        private final String[] keywords;
        private final Pattern excluded;

        Rule(String regex, double threshold, String keywords, String exclusions) {
            pattern = Pattern.compile(regex);
            this.threshold = threshold;
            this.keywords = keywords.split("\\|");
            excluded = exclusions.isEmpty() ? null : Pattern.compile(exclusions);
        }

        void mark(String line, String lower, BitSet hidden) {
            for (String keyword : keywords) {
                if (!lower.contains(keyword)) continue;
                var matcher = pattern.matcher(line);
                int group = matcher.groupCount() == 0 ? 0 : 1;
                while (matcher.find()) {
                    String value = matcher.group(group);
                    if ((excluded == null || !excluded.matcher(value).find()) && entropy(value) > threshold)
                        hidden.set(matcher.start(group), matcher.end(group));
                }
                return;
            }
        }

        // Selected provider token alphabets are ASCII.
        private static double entropy(String value) {
            int[] counts = new int[128];
            for (int i = 0; i < value.length(); i++) counts[value.charAt(i)]++;
            double bits = 0;
            for (int count : counts) {
                if (count == 0) continue;
                double p = (double) count / value.length();
                bits -= p * Math.log(p) / Math.log(2);
            }
            return bits;
        }
    }

    // Mark on the original line so short matches cannot obscure longer overlapping ones.
    private static String mask(String line) {
        String original = line;
        if (line.indexOf(27) >= 0) line = COLOR.matcher(line).replaceAll("");
        var hidden = new BitSet();
        for (var pattern : CONTEXT) {
            var matcher = pattern.matcher(line);
            while (matcher.find()) hidden.set(matcher.start(1), matcher.end(1));
        }
        String lower = line.toLowerCase(Locale.ROOT);
        for (var rule : GitleaksRules.RULES) rule.mark(line, lower, hidden);
        if (hidden.isEmpty()) return original;
        var result = new StringBuilder();
        int pos = 0;
        for (int start = hidden.nextSetBit(0); start >= 0; start = hidden.nextSetBit(pos)) {
            result.append(line, pos, start).append(MASK);
            pos = hidden.nextClearBit(start);
        }
        return result.append(line, pos, line.length()).toString();
    }

    // Command lines may include quoted strings or shell concatenation. When a
    // credential argument starts, never try to infer where its value ends.
    private static final Pattern AUDIT_SECRET = Pattern.compile("(?i)"
            + "(?:^|[\\s;|&])(?:--?(?:pass(?:word|wd|phrase)?|(?:[a-z0-9]+[-_]?)*token|secret|api[-_]?key|"
            + "access[-_]?key|secret[-_]?key|client[-_]?secret|private[-_]?key|credentials?|auth|user)|-u|-p)(?:\\s+|=)"
            + "|(?:[\\w.-]*(?:pass(?:word|wd|phrase)?|token|secret|api[-_]?key|access[-_]?key|credential|pwd)[\\w.-]*"
            + "|authorization)[\"']?\\s*[:=]\\s*"
            + "|\\b(?:bearer|basic|sshpass)\\s+|-----BEGIN |\\b(?:mysql|mariadb|mysqldump|mysqladmin)\\b.*?\\s-p"
            + "|\\b(?:gh[pousr]_|github_pat_|glpat-|sk-|xox[bap]-|AIza|AKIA)[a-z0-9_-]{12,}"
            + "|\\b[0-9a-f]{32,}\\b|[a-z0-9_+=-]{48,}");

    public static String auditCommand(String command) {
        if (command == null || command.isBlank()) return "";
        if (command.chars().anyMatch(Character::isISOControl)) return "Command withheld";
        String safe = redact(command);
        var matches = AUDIT_SECRET.matcher(safe);
        while (matches.find()) {
            String key = matches.group();
            if (key.strip().matches("billableTokens\\s*:") && matches.start() > 0
                    && safe.substring(0, matches.start()).stripTrailing().matches(".*[,{]")
                    && safe.substring(matches.end()).matches("[01]\\s*[,}].*")) continue;
            int end = (key.endsWith("=") || key.endsWith(":") || key.endsWith(" "))
                    && !key.matches("[a-zA-Z0-9_+=-]{48,}") ? matches.end() : matches.start();
            return safe.substring(0, end) + MASK;
        }
        return safe;
    }

    public static String redact(String text) {
        var result = new StringBuilder();
        var stream = new Stream(result::append);
        stream.accept(text);
        stream.finish();
        return result.toString();
    }

    /** One instance per channel. Buffer incomplete lines so a poll cannot expose a token prefix. */
    static final class Stream {
        private static final int LIMIT = 65_536;
        private static final Pattern BEGIN = Pattern.compile("-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----");
        private static final Pattern END = Pattern.compile("-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----");
        private static final Pattern PROMPT = Pattern.compile("(?i)(?:waiting|[a-z .@/\\[\\]()-]{1,160}[:?]) *");
        private final Consumer<String> sink;
        private final StringBuilder line = new StringBuilder();
        private boolean key;
        private boolean overflow;
        private int shown;

        Stream(Consumer<String> sink) { this.sink = sink; }

        void accept(String chunk) {
            for (int i = 0; i < chunk.length(); i++) {
                char c = chunk.charAt(i);
                if (c == '\n' || c == '\r') {
                    finish();
                    sink.accept(String.valueOf(c));
                } else if (!overflow) {
                    if (line.length() == LIMIT) {
                        overflow = true;
                        if (BEGIN.matcher(line).find()) key = true;
                        line.delete(0, LIMIT - 256);
                    }
                    line.append(c);
                } else {
                    if (line.length() == 512) {
                        if (BEGIN.matcher(line).find()) key = true;
                        line.delete(0, 256);
                    }
                    line.append(c);
                }
            }
            if (!key && !overflow && line.length() > 0 && line.length() <= 201
                    && !SCHEME_PREFIX.matcher(line).find()
                    && PROMPT.matcher(line).matches() && !BEGIN.matcher(line).find()
                    && shown < line.length() && mask(line.toString()).contentEquals(line)) {
                // Retain context for a split "Password: " or "Authorization: " value.
                sink.accept(line.substring(shown));
                if (line.indexOf(":") < 0) line.setLength(0);
                else shown = line.length();
            }
        }

        // A delivered reply separates the visible prompt from the next status message.
        void inputDelivered() {
            if (shown > 0 && shown == line.length()) {
                shown = 0;
                line.setLength(0);
            }
        }

        void finish() {
            if (overflow) {
                sink.accept(MASK);
                if (BEGIN.matcher(line).find()) key = true;
                overflow = false;
            } else if (!line.isEmpty()) {
                String value = line.toString();
                if (key || BEGIN.matcher(value).find()) {
                    if (!key) sink.accept(MASK);
                    key = !END.matcher(value).find();
                } else {
                    String safe = mask(value);
                    if (shown < safe.length()) sink.accept(safe.substring(shown));
                }
            }
            shown = 0;
            line.setLength(0);
        }
    }
}
