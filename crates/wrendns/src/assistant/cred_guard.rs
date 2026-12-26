// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-901 (T59.3 AC5; ADR-1149; design section 8.2) - heuristic refusal of `ask_user`
//! questions or options that ask for passwords, keys, tokens, PINs, or second-factor codes.
//!
//! This detector is a heuristic across English and common UI languages; it is **not** relied on
//! as the sole defense. The real guarantees are that the assistant has no use for a credential,
//! no proposable route accepts one, and the UI shows [`STANDING_NO_PASSWORD_LINE`] beneath every
//! free-text box.

/// Standing notice shown under every `ask_user` free-text input box (design section 8.2).
pub(crate) const STANDING_NO_PASSWORD_LINE: &str =
    "The assistant never needs a password, API key, PIN, or security code.";

/// Multi-word phrases (case-insensitive substring match).
const SUBSTRING_PHRASES: &[&str] = &[
    // English
    "api key",
    "api-key",
    "api_key",
    "access key",
    "private key",
    "secret key",
    "auth key",
    "anthropic key",
    "ssh key",
    "signing key",
    "encryption key",
    "session cookie",
    "auth token",
    "access token",
    "bearer token",
    "api token",
    "refresh token",
    "personal access token",
    "pass phrase",
    "pass code",
    "pass word",
    "one-time code",
    "one time code",
    "one-time password",
    "one time password",
    "two-factor",
    "two factor",
    "second factor",
    "multi-factor",
    "multi factor",
    "2fa code",
    "mfa code",
    "totp code",
    "otp code",
    "authenticator code",
    "authenticator app",
    "verification code",
    "security code",
    "recovery code",
    "backup code",
    "reset code",
    "pin code",
    "pin number",
    "login credentials",
    "sign-in credentials",
    // Multilingual (Latin script)
    "mot de passe",
    "code de récupération",
    "code de verification",
    "code de vérification",
    "code pin",
    "contraseña",
    "contrasena",
    "código de recuperación",
    "codigo de recuperacion",
    "código de verificación",
    "codigo de verificacion",
    "código de autenticador",
    "codigo de autenticador",
    "clave privada",
    "clave de api",
    "palavra-passe",
    "código de recuperação",
    "codigo de recuperacao",
    "código de verificação",
    "codigo de verificacao",
    "bestätigungscode",
    "bestaetigungscode",
    "wiederherstellungscode",
    "einmalpasswort",
    "zwei-faktor",
    "herstelcode",
    "verificatiecode",
    "kod odzyskiwania",
    "kod weryfikacyjny",
    "код восстановления",
    "код подтверждения",
    "двухфактор",
    // Non-Latin scripts (substring match is appropriate since spaces are not word delimiters)
    "пароль",
    "пароля",
    "паролем",
    "пин-код",
    "токеном",
    "パスワード",
    "パスコード",
    "認証コード",
    "リカバリーコード",
    "回復コード",
    "暗証番号",
    "密码",
    "密碼",
    "口令",
    "验证码",
    "驗證碼",
    "恢复代码",
    "恢復代碼",
    "动态口令",
    "秘密鍵",
    "비밀번호",
    "패스워드",
    "인증 코드",
    "인증코드",
    "복구 코드",
    "복구코드",
];

/// Single words matched strictly on Unicode alphanumeric token boundaries so words like
/// `pinning`, `spin`, `desktop`, `monkey`, or `keyboard` do not trigger false positives.
const WORD_TERMS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passphrases",
    "passcode",
    "passcodes",
    "pin",
    "pins",
    "otp",
    "totp",
    "hotp",
    "2fa",
    "mfa",
    "cvv",
    "cvc",
    "apikey",
    "credentials",
    "contraseña",
    "contrasena",
    "passwort",
    "kennwort",
    "senha",
    "wachtwoord",
    "hasło",
    "haslo",
    "motdepasse",
];

/// Single-word terms that ask for a credential only when paired with a request verb in the same
/// text (so e.g. `"Which API key setting is enabled?"` isn't over-blocked, wait: asking for a
/// token/secret/key value should be refused conservatively).
const VALUE_ASK_WORDS: &[&str] = &["secret", "secrets", "token", "tokens", "cookie", "cookies"];
const ASK_VERBS: &[&str] = &[
    "enter", "paste", "type", "share", "provide", "give", "send", "input", "what", "tell",
];

/// Returns `Err` with a static explanation if `question` or any option looks like it asks the
/// person for a credential, key, token, PIN, or second-factor code.
pub(crate) fn check_ask_user(
    question: &str,
    options: &[(String, String)],
) -> Result<(), &'static str> {
    if let Some(reason) = check_text(question) {
        return Err(reason);
    }
    for (label, desc) in options {
        if let Some(reason) = check_text(label).or_else(|| check_text(desc)) {
            return Err(reason);
        }
    }
    Ok(())
}

fn check_text(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    for phrase in SUBSTRING_PHRASES {
        if lower.contains(phrase) {
            return Some(
                "ask_user cannot ask for a password, key, token, PIN, or verification/recovery code",
            );
        }
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    for w in &words {
        if WORD_TERMS.contains(w) {
            return Some(
                "ask_user cannot ask for a password, key, token, PIN, or verification/recovery code",
            );
        }
    }
    let has_ask_verb = words.iter().any(|w| ASK_VERBS.contains(w));
    if has_ask_verb && words.iter().any(|w| VALUE_ASK_WORDS.contains(w)) {
        return Some(
            "ask_user cannot ask for a password, key, token, PIN, or verification/recovery code",
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agt_901_cred_guard_blocks_credentials_across_languages_without_false_positives() {
        // Caught wordings (recorded for T59.3 AC5 / §13):
        let blocked = [
            "Please enter your password to continue",
            "What is your Wi-Fi passphrase?",
            "Type your 6-digit authenticator code",
            "Share one recovery code so I can verify your account",
            "What is your backup code?",
            "Enter the 2FA code from your app",
            "Give me your TOTP code",
            "What is your PIN?",
            "Paste your API key here",
            "Please send your access token",
            "Paste your session cookie",
            "¿Cuál es tu contraseña?",
            "Quel est votre mot de passe ?",
            "Bitte gib dein Passwort ein",
            "Qual é a sua senha?",
            "Введите ваш пароль",
            "パスワードを入力してください",
            "请输入您的密码",
            "비밀번호를 입력하세요",
        ];
        for q in blocked {
            assert!(check_ask_user(q, &[]).is_err(), "expected block for: {q}");
        }

        // Caught inside option label or description too.
        assert!(
            check_ask_user(
                "How should we proceed?",
                &[("Provide PIN".into(), "Needed to unlock".into())]
            )
            .is_err()
        );
        assert!(
            check_ask_user(
                "Which check?",
                &[("Option A".into(), "Paste your recovery code".into())]
            )
            .is_err()
        );

        // Innocent troubleshooting questions must pass (word-boundary check).
        let allowed = [
            (
                "Which device is having trouble?",
                vec![
                    ("Desktop PC".into(), "The wired workstation".into()),
                    ("Phone".into(), "Connected over Wi-Fi".into()),
                ],
            ),
            (
                "Should we focus on pinning the upstream or checking DNSSEC?",
                vec![
                    ("Check upstream".into(), "Inspect latency spikes".into()),
                    ("Check DNSSEC".into(), "Look for SERVFAIL answers".into()),
                ],
            ),
            (
                "When did the problem start?",
                vec![
                    ("Last hour".into(), "Recent change".into()),
                    ("Yesterday".into(), "Ongoing issue".into()),
                ],
            ),
            (
                "Is this happening on your keyboard-connected laptop or tablet?",
                vec![
                    ("Laptop".into(), "Primary laptop".into()),
                    ("Tablet".into(), "Guest Wi-Fi".into()),
                ],
            ),
        ];
        for (q, opts) in allowed {
            assert!(
                check_ask_user(q, &opts).is_ok(),
                "false positive on: {q} / {opts:?}"
            );
        }
        assert_ne!(STANDING_NO_PASSWORD_LINE, "");
    }
}
