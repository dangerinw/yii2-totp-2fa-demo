<?php

declare(strict_types=1);

namespace App\Tests;

use App\TotpService;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TotpServiceTest extends TestCase
{
    /**
     * RFC 6238 Appendix B test secret: ASCII "12345678901234567890" (20 bytes).
     */
    private const RFC_SECRET_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    public function testGenerateSecretProducesValidBase32String(): void
    {
        $service = new TotpService();
        $secret = $service->generateSecret(20);

        $this->assertSame(32, strlen($secret));
        $this->assertMatchesRegularExpression('/^[A-Z2-7]+$/', $secret);
        $this->assertSame(20, strlen($service->base32Decode($secret)));
    }

    public function testBase32EncodeDecodeRoundTripAndNormalization(): void
    {
        $service = new TotpService();
        $raw = "Hello-TOTP!\x00\xff";
        $encoded = $service->base32Encode($raw);

        $this->assertSame($raw, $service->base32Decode($encoded));
        // Ignores lowercase, whitespace, hyphens, and '=' padding.
        $formatted = strtolower(chunk_split($encoded, 4, ' ')) . '===';
        $this->assertSame($raw, $service->base32Decode($formatted));
    }

    /**
     * Official RFC 6238 Appendix B SHA-1 8-digit test vectors.
     */
    #[DataProvider('rfc6238Sha1Vectors')]
    public function testMatchesRfc6238Sha1Vectors(int $timestamp, string $expectedCode): void
    {
        $service = new TotpService(digits: 8, period: 30, algorithm: 'sha1');

        $this->assertSame($expectedCode, $service->getCode(self::RFC_SECRET_BASE32, $timestamp));
    }

    public static function rfc6238Sha1Vectors(): array
    {
        return [
            'T=59' => [59, '94287082'],
            'T=1111111109' => [1111111109, '07081804'],
            'T=1111111111' => [1111111111, '14050471'],
            'T=1234567890' => [1234567890, '89005924'],
            'T=2000000000' => [2000000000, '69279037'],
            'T=20000000000' => [20000000000, '65353130'],
        ];
    }

    public function testVerifyCodeAllowsConfiguredClockSkewWindow(): void
    {
        $service = new TotpService(digits: 6, period: 30);
        $secret = $service->generateSecret();
        $now = 1_700_000_000;

        $previousCode = $service->getCode($secret, $now - 30);
        $currentCode = $service->getCode($secret, $now);
        $nextCode = $service->getCode($secret, $now + 30);
        $staleCode = $service->getCode($secret, $now - 90);

        $this->assertTrue($service->verifyCode($secret, $previousCode, window: 1, timestamp: $now));
        $this->assertTrue($service->verifyCode($secret, $currentCode, window: 1, timestamp: $now));
        $this->assertTrue($service->verifyCode($secret, $nextCode, window: 1, timestamp: $now));
        $this->assertFalse($service->verifyCode($secret, $staleCode, window: 1, timestamp: $now));
    }

    public function testVerifyCodeWithStepPreventsReplayWithinSameWindow(): void
    {
        $service = new TotpService(digits: 6, period: 30);
        $secret = $service->generateSecret();
        $now = 1_700_000_010;
        $code = $service->getCode($secret, $now);

        $firstStep = $service->verifyCodeWithStep($secret, $code, window: 1, timestamp: $now);
        $this->assertNotNull($firstStep);

        // Replaying the same code at the same time-step or an earlier step must fail.
        $replay = $service->verifyCodeWithStep(
            secret: $secret,
            code: $code,
            window: 1,
            timestamp: $now,
            lastAcceptedStep: $firstStep,
        );
        $this->assertNull($replay);

        // Next 30s window succeeds.
        $later = $now + 30;
        $nextCode = $service->getCode($secret, $later);
        $nextStep = $service->verifyCodeWithStep(
            secret: $secret,
            code: $nextCode,
            window: 1,
            timestamp: $later,
            lastAcceptedStep: $firstStep,
        );
        $this->assertSame($firstStep + 1, $nextStep);
    }

    public function testRejectsMalformedOtpCodes(): void
    {
        $service = new TotpService(digits: 6, period: 30);
        $secret = $service->generateSecret();

        $this->assertFalse($service->verifyCode($secret, ''));
        $this->assertFalse($service->verifyCode($secret, '12345'));
        $this->assertFalse($service->verifyCode($secret, '1234567'));
        $this->assertFalse($service->verifyCode($secret, 'abcdef'));
    }

    public function testBuildsValidProvisioningUri(): void
    {
        $service = new TotpService(digits: 6, period: 30, algorithm: 'sha1');
        $uri = $service->getProvisioningUri(self::RFC_SECRET_BASE32, 'alice@example.com', 'Demo ERP');

        $this->assertStringStartsWith('otpauth://totp/Demo%20ERP%3Aalice%40example.com?', $uri);
        $this->assertStringContainsString('secret=' . self::RFC_SECRET_BASE32, $uri);
        $this->assertStringContainsString('issuer=Demo%20ERP', $uri);
        $this->assertStringContainsString('digits=6', $uri);
        $this->assertStringContainsString('period=30', $uri);
    }

    public function testThrowsOnInvalidBase32Character(): void
    {
        $service = new TotpService();

        $this->expectException(InvalidArgumentException::class);
        $service->base32Decode('INVALID1890!');
    }
}
