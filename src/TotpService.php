<?php

declare(strict_types=1);

namespace App;

use InvalidArgumentException;

/**
 * RFC 6238 / RFC 4226 Time-based One-Time Password (TOTP) service.
 *
 * Designed as a zero-dependency core service compatible with Google Authenticator,
 * Microsoft Authenticator, and standard TOTP apps.
 */
final class TotpService
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function __construct(
        private readonly int $digits = 6,
        private readonly int $period = 30,
        private readonly string $algorithm = 'sha1',
    ) {
        if ($this->digits < 6 || $this->digits > 8) {
            throw new InvalidArgumentException('OTP digits must be between 6 and 8.');
        }
        if ($this->period < 1) {
            throw new InvalidArgumentException('TOTP period must be at least 1 second.');
        }
        if (!in_array(strtolower($this->algorithm), ['sha1', 'sha256', 'sha512'], true)) {
            throw new InvalidArgumentException('Unsupported HMAC algorithm.');
        }
    }

    /**
     * Generate a cryptographically secure Base32 secret (default 20 bytes = 160 bits).
     */
    public function generateSecret(int $byteLength = 20): string
    {
        if ($byteLength < 10) {
            throw new InvalidArgumentException('Secret byte length must be at least 10 bytes.');
        }

        return $this->base32Encode(random_bytes($byteLength));
    }

    /**
     * Build a standard otpauth:// URI for authenticator app QR provisioning.
     */
    public function getProvisioningUri(string $secret, string $accountName, string $issuer): string
    {
        $label = rawurlencode($issuer . ':' . $accountName);
        $params = http_build_query([
            'secret' => $this->normalizeSecret($secret),
            'issuer' => $issuer,
            'algorithm' => strtoupper($this->algorithm),
            'digits' => $this->digits,
            'period' => $this->period,
        ], '', '&', PHP_QUERY_RFC3986);

        return "otpauth://totp/{$label}?{$params}";
    }

    /**
     * Compute the TOTP code for a given Base32 secret and Unix timestamp.
     */
    public function getCode(string $secret, ?int $timestamp = null): string
    {
        $time = $timestamp ?? time();
        $counter = intdiv($time, $this->period);

        return $this->generateHotp($secret, $counter);
    }

    /**
     * Verify a user-submitted OTP code within the allowed +/- $window time steps.
     *
     * Returns true if valid, or false otherwise. Use verifyCodeWithStep() if you
     * also store the last accepted step to prevent replay attacks within the same window.
     */
    public function verifyCode(
        string $secret,
        string $code,
        int $window = 1,
        ?int $timestamp = null,
    ): bool {
        return $this->verifyCodeWithStep($secret, $code, $window, $timestamp) !== null;
    }

    /**
     * Verify a code and return the matching time-step counter on success, or null on failure.
     */
    public function verifyCodeWithStep(
        string $secret,
        string $code,
        int $window = 1,
        ?int $timestamp = null,
        ?int $lastAcceptedStep = null,
    ): ?int {
        $normalizedCode = trim($code);
        if (!preg_match('/^\d{' . $this->digits . '}$/', $normalizedCode)) {
            return null;
        }

        if ($window < 0) {
            throw new InvalidArgumentException('Window must be non-negative.');
        }

        $time = $timestamp ?? time();
        $currentStep = intdiv($time, $this->period);

        for ($offset = -$window; $offset <= $window; $offset++) {
            $step = $currentStep + $offset;
            if ($step < 0) {
                continue;
            }
            if ($lastAcceptedStep !== null && $step <= $lastAcceptedStep) {
                continue;
            }

            $expected = $this->generateHotp($secret, $step);
            if (hash_equals($expected, $normalizedCode)) {
                return $step;
            }
        }

        return null;
    }

    /**
     * Generate an HOTP code for an integer counter per RFC 4226.
     */
    private function generateHotp(string $secret, int $counter): string
    {
        $binarySecret = $this->base32Decode($secret);
        $counterBytes = pack('J', $counter);
        $hash = hash_hmac(strtolower($this->algorithm), $counterBytes, $binarySecret, true);

        $offset = ord($hash[strlen($hash) - 1]) & 0x0F;
        $truncated = (
            ((ord($hash[$offset]) & 0x7F) << 24) |
            ((ord($hash[$offset + 1]) & 0xFF) << 16) |
            ((ord($hash[$offset + 2]) & 0xFF) << 8) |
            (ord($hash[$offset + 3]) & 0xFF)
        );

        $otp = $truncated % (10 ** $this->digits);

        return str_pad((string) $otp, $this->digits, '0', STR_PAD_LEFT);
    }

    /**
     * Encode raw binary bytes into an unpadded Base32 string.
     */
    public function base32Encode(string $data): string
    {
        if ($data === '') {
            return '';
        }

        $buffer = 0;
        $bitsLeft = 0;
        $output = '';

        $length = strlen($data);
        for ($i = 0; $i < $length; $i++) {
            $buffer = ($buffer << 8) | ord($data[$i]);
            $bitsLeft += 8;

            while ($bitsLeft >= 5) {
                $bitsLeft -= 5;
                $index = ($buffer >> $bitsLeft) & 0x1F;
                $output .= self::BASE32_ALPHABET[$index];
            }
        }

        if ($bitsLeft > 0) {
            $index = ($buffer << (5 - $bitsLeft)) & 0x1F;
            $output .= self::BASE32_ALPHABET[$index];
        }

        return $output;
    }

    /**
     * Decode a Base32 string (ignoring spaces, hyphens, and '=' padding) into binary bytes.
     */
    public function base32Decode(string $encoded): string
    {
        $clean = $this->normalizeSecret($encoded);
        if ($clean === '') {
            throw new InvalidArgumentException('Base32 secret must not be empty.');
        }

        $buffer = 0;
        $bitsLeft = 0;
        $output = '';

        $length = strlen($clean);
        for ($i = 0; $i < $length; $i++) {
            $char = $clean[$i];
            $value = strpos(self::BASE32_ALPHABET, $char);
            if ($value === false) {
                throw new InvalidArgumentException("Invalid Base32 character: {$char}");
            }

            $buffer = ($buffer << 5) | $value;
            $bitsLeft += 5;

            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $output .= chr(($buffer >> $bitsLeft) & 0xFF);
            }
        }

        return $output;
    }

    private function normalizeSecret(string $secret): string
    {
        return rtrim(strtoupper(preg_replace('/[\s-]+/', '', $secret) ?? ''), '=');
    }
}
