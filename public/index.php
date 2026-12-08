<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use App\TotpService;

session_start();

$totp = new TotpService();
$issuer = 'DemoERP';
$account = 'developer@example.com';

if (isset($_POST['regenerate']) || empty($_SESSION['demo_secret'])) {
    $_SESSION['demo_secret'] = $totp->generateSecret();
    unset($_SESSION['last_accepted_step']);
}

$secret = (string) $_SESSION['demo_secret'];
$uri = $totp->getProvisioningUri($secret, $account, $issuer);
$currentCode = $totp->getCode($secret);
$secondsRemaining = 30 - (time() % 30);

$resultMessage = null;
$resultSuccess = null;

if (isset($_POST['verify_code'])) {
    $submitted = (string) ($_POST['code'] ?? '');
    $lastStep = isset($_SESSION['last_accepted_step']) ? (int) $_SESSION['last_accepted_step'] : null;
    $matchedStep = $totp->verifyCodeWithStep($secret, $submitted, window: 1, lastAcceptedStep: $lastStep);

    if ($matchedStep !== null) {
        $_SESSION['last_accepted_step'] = $matchedStep;
        $resultSuccess = true;
        $resultMessage = "Verified successfully (time step: {$matchedStep}). Re-submitting this same step is now blocked against replay.";
    } else {
        $resultSuccess = false;
        $resultMessage = 'Invalid, expired, or already-used OTP code.';
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TOTP 2FA Interactive Demo</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
        .card { max-width: 640px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,.35); }
        h1 { margin-top: 0; font-size: 1.4rem; color: #38bdf8; }
        .box { background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 1rem; margin: 1rem 0; word-break: break-all; }
        .code { font-size: 2rem; font-weight: 700; letter-spacing: .3rem; color: #4ade80; }
        input[type="text"] { width: 100%; box-sizing: border-box; padding: .75rem; font-size: 1.1rem; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; margin-bottom: .75rem; }
        button { padding: .65rem 1.2rem; border: 0; border-radius: 8px; font-weight: 600; cursor: pointer; background: #38bdf8; color: #0f172a; }
        button.secondary { background: #475569; color: #f8fafc; margin-left: .5rem; }
        .alert { padding: .75rem 1rem; border-radius: 8px; margin-top: 1rem; }
        .ok { background: rgba(34, 197, 94, .18); border: 1px solid #22c55e; color: #86efac; }
        .err { background: rgba(239, 68, 68, .18); border: 1px solid #ef4444; color: #fca5a5; }
        small { color: #94a3b8; }
    </style>
</head>
<body>
<div class="card">
    <h1>TOTP 2FA Interactive Demo (RFC 6238)</h1>
    <p><small>Add the secret below into Google Authenticator or test directly with the live simulated token.</small></p>

    <div class="box">
        <div><strong>Base32 Secret:</strong> <code><?= htmlspecialchars($secret, ENT_QUOTES) ?></code></div>
        <div style="margin-top:.5rem;"><strong>Provisioning URI:</strong><br><small><?= htmlspecialchars($uri, ENT_QUOTES) ?></small></div>
    </div>

    <div class="box">
        <div><strong>Current Server TOTP (Simulated Authenticator):</strong></div>
        <div class="code"><?= htmlspecialchars($currentCode, ENT_QUOTES) ?></div>
        <small>Refreshes in ~<?= $secondsRemaining ?>s</small>
    </div>

    <form method="post">
        <label for="code"><strong>Verify 6-digit OTP</strong></label>
        <input id="code" name="code" type="text" maxlength="6" placeholder="000000" autocomplete="one-time-code">
        <button type="submit" name="verify_code" value="1">Verify Code</button>
        <button type="submit" name="regenerate" value="1" class="secondary">Generate New Secret</button>
    </form>

    <?php if ($resultMessage !== null): ?>
        <div class="alert <?= $resultSuccess ? 'ok' : 'err' ?>">
            <?= htmlspecialchars($resultMessage, ENT_QUOTES) ?>
        </div>
    <?php endif; ?>
</div>
</body>
</html>
