# Yii2 / PHP 8+ TOTP Two-Factor Authentication (2FA) Demo

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-38bdf8?style=flat-square)](https://dangerinw.github.io/yii2-totp-2fa-demo/)

Clean-room **RFC 6238 / RFC 4226** Time-based One-Time Password (TOTP) implementation compatible with **Google Authenticator** and standard authenticator apps, paired with **Yii2 MVC integration examples** and PHPUnit test vectors.

> **Live Interactive Demo (GitHub Pages):** https://dangerinw.github.io/yii2-totp-2fa-demo/

> **Background:** Built as a standalone, open-source reference demonstrating the TOTP 2FA architecture I designed and deployed in production enterprise systems.

---

## Features

- **Zero-dependency Core (`src/TotpService.php`):**
  - Cryptographically secure Base32 secret generation (`random_bytes`).
  - Pure PHP Base32 encoder/decoder with whitespace/padding normalization.
  - Standard `otpauth://totp/...` provisioning URI builder.
  - Constant-time verification (`hash_equals`) with configurable clock-skew window (`+/- N` 30-second steps).
  - **Replay Protection (`verifyCodeWithStep`):** Tracks the last accepted time-step so a valid 6-digit code cannot be reused within the same 30-second window.
- **Yii2 Integration Reference (`examples/yii2/`):**
  - Database migration (`totp_secret`, `totp_enabled`, `totp_last_step`).
  - `OtpVerificationForm` model handling two-step session login & replay-safe validation.
  - `TwoFactorController` for setup, verification, and disabling 2FA.
- **Interactive Local Demo (`public/index.php`):** Test secret generation, live OTP calculation, and verification in your browser.
- **Unit Tested (`tests/TotpServiceTest.php`):** Verified against official **RFC 6238 Appendix B** SHA-1 test vectors.

---

## Architecture Flow

```mermaid
sequenceDiagram
    participant U as User (Browser)
    participant A as Yii2 / PHP App
    participant G as Authenticator App
    U->>A: 1. Submit username & password
    A->>A: Verify password; store pending user ID in session
    A-->>U: 2. Prompt for 6-digit TOTP code
    G-->>U: Display current 6-digit code
    U->>A: 3. Submit OTP code
    A->>A: Verify via TotpService::verifyCodeWithStep (step > totp_last_step)
    A-->>U: 4. Update totp_last_step & complete authenticated session
```

---

## Project Structure

```text
yii2-totp-2fa-demo/
├── src/
│   └── TotpService.php                  # Core RFC 6238 TOTP & Base32 service
├── docs/
│   └── index.html                       # Static GitHub Pages interactive demo (QR + Web Crypto)
├── examples/yii2/
│   ├── controllers/TwoFactorController.php
│   ├── migrations/m000001_000001_add_totp_to_user.php
│   └── models/OtpVerificationForm.php
├── public/
│   └── index.php                        # Interactive browser demo
├── tests/
│   └── TotpServiceTest.php              # PHPUnit tests + RFC 6238 vectors
├── composer.json
└── phpunit.xml
```

---

## Quick Start

### 1. Install dependencies & run unit tests

```bash
composer install
composer test
```

### 2. Run the interactive browser demo

```bash
php -S 127.0.0.1:8080 -t public
```

Open `http://127.0.0.1:8080` in your browser to generate a Base32 secret, inspect the `otpauth://` provisioning URI, and test OTP verification + replay protection.

---

## Security Considerations for Production

- **Store secrets encrypted at rest** (e.g., `Yii::$app->security->encryptByKey()`) rather than plaintext in the database.
- **Rate-limit OTP attempts** on `/two-factor/verify` to prevent brute-force guessing across the 1,000,000 6-digit space.
- **Provide backup recovery codes** (hashed like passwords) in case a user loses their authenticator device.
