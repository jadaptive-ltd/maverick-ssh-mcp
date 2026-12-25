package com.jadaptive.mcp;

// Adapted from gitleaks/gitleaks v8.24.3 config/gitleaks.toml (MIT, see META-INF/GITLEAKS-LICENSE).
// Terminal output has no paths. Only per-secret exclusions apply, never repository exclusions.
final class GitleaksRules {
    private GitleaksRules() {}

    static final CredentialRedactor.Rule[] RULES = {
        // aws-access-token
        new CredentialRedactor.Rule("\\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\\b",
                3, "a3t|akia|asia|abia|acca", ".+EXAMPLE$"),
        // gcp-api-key
        new CredentialRedactor.Rule("\\b(AIza[\\w-]{35})(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                3, "aiza", "AIzaSyabcdefghijklmnopqrstuvwxyz1234567|"
                + "AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs|"
                + "AIzaSyCkEhVjf3pduRDt6d1yKOMitrUEke8agEM|"
                + "AIzaSyDMAScliyLx7F0NPDEJi1QmyCgHIAODrlU|"
                + "AIzaSyD3asb-2pEZVqMkmL6M9N6nHZRR_znhrh0|"
                + "AIzayDNSXIbFmlXbIE6mCzDLQAqITYefhixbX4A|"
                + "AIzaSyAdOS2zB6NCsk1pCdZ4-P6GBdi_UUPwX7c|"
                + "AIzaSyASWm6HmTMdYWpgMnjRBjxcQ9CKctWmLd4|"
                + "AIzaSyANUvH9H9BsUccjsu2pCmEkOPjjaXeDQgY|"
                + "AIzaSyA5_iVawFQ8ABuTZNUdcwERLJv_a_p4wtM|"
                + "AIzaSyA4UrcGxgwQFTfaI3no3t7Lt1sjmdnP5sQ|"
                + "AIzaSyDSb51JiIcB6OJpwwMicseKRhhrOq1cS7g|"
                + "AIzaSyBF2RrAIm4a0mO64EShQfqfd2AFnzAvvuU|"
                + "AIzaSyBcE-OOIbhjyR83gm4r2MFCu4MJmprNXsw|"
                + "AIzaSyB8qGxt4ec15vitgn44duC5ucxaOi4FmqE|"
                + "AIzaSyA8vmApnrHNFE0bApF4hoZ11srVL_n0nvY"),
        // github-app-token
        new CredentialRedactor.Rule("(?:ghu|ghs)_[0-9a-zA-Z]{36}",
                3, "ghu_|ghs_", ""),
        // github-fine-grained-pat
        new CredentialRedactor.Rule("github_pat_\\w{82}",
                3, "github_pat_", ""),
        // github-oauth
        new CredentialRedactor.Rule("gho_[0-9a-zA-Z]{36}",
                3, "gho_", ""),
        // github-pat
        new CredentialRedactor.Rule("ghp_[0-9a-zA-Z]{36}",
                3, "ghp_", ""),
        // github-refresh-token
        new CredentialRedactor.Rule("ghr_[0-9a-zA-Z]{36}",
                3, "ghr_", ""),
        // gitlab-pat
        new CredentialRedactor.Rule("glpat-[\\w-]{20}",
                3, "glpat-", ""),
        // gitlab-pat-routable
        new CredentialRedactor.Rule("\\bglpat-[0-9a-zA-Z_-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b",
                4, "glpat-", ""),
        // jwt
        new CredentialRedactor.Rule("\\b(ey[a-zA-Z0-9]{17,}\\.ey[a-zA-Z0-9\\/\\\\_-]{17,}\\.(?:[a-zA-Z0-9\\/\\\\_-]{10,}={0,2})?)(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                3, "ey", ""),
        // npm-access-token
        new CredentialRedactor.Rule("(?i)\\b(npm_[a-z0-9]{36})(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                2, "npm_", ""),
        // openai-api-key
        new CredentialRedactor.Rule("\\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                3, "t3blbkfj", ""),
        // pypi-upload-token
        new CredentialRedactor.Rule("pypi-AgEIcHlwaS5vcmc[\\w-]{50,1000}",
                3, "pypi-ageichlwas5vcmc", ""),
        // sendgrid-api-token
        new CredentialRedactor.Rule("\\b(SG\\.(?i)[a-z0-9=_\\-\\.]{66})(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                2, "sg.", ""),
        // slack-bot-token
        new CredentialRedactor.Rule("xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
                3, "xoxb", ""),
        // slack-user-token
        new CredentialRedactor.Rule("xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}",
                2, "xoxp-|xoxe-", ""),
        // stripe-access-token
        new CredentialRedactor.Rule("\\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\\x60'\"\\s;]|\\\\[nr]|$)",
                2, "sk_test|sk_live|sk_prod|rk_test|rk_live|rk_prod", ""),
    };
}
