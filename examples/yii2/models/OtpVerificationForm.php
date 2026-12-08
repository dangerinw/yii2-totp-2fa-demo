<?php

declare(strict_types=1);

namespace app\models;

use App\TotpService;
use Yii;
use yii\base\Model;

/**
 * Two-step OTP login verification form for Yii2.
 *
 * Expects a pending user ID stored in session after primary password verification.
 */
class OtpVerificationForm extends Model
{
    public string $code = '';

    private ?object $user = null;

    public function __construct(
        private readonly TotpService $totp = new TotpService(),
        array $config = [],
    ) {
        parent::__construct($config);
    }

    public function rules(): array
    {
        return [
            ['code', 'required'],
            ['code', 'trim'],
            ['code', 'match', 'pattern' => '/^\d{6}$/', 'message' => 'Enter a 6-digit authenticator code.'],
            ['code', 'validateOtp'],
        ];
    }

    public function validateOtp(string $attribute): void
    {
        if ($this->hasErrors()) {
            return;
        }

        $user = $this->getPendingUser();
        if ($user === null || empty($user->totp_secret)) {
            $this->addError($attribute, 'Two-factor session expired. Please sign in again.');
            return;
        }

        $acceptedStep = $this->totp->verifyCodeWithStep(
            secret: (string) $user->totp_secret,
            code: $this->code,
            window: 1,
            lastAcceptedStep: $user->totp_last_step !== null ? (int) $user->totp_last_step : null,
        );

        if ($acceptedStep === null) {
            $this->addError($attribute, 'Invalid or already used verification code.');
            return;
        }

        $user->totp_last_step = $acceptedStep;
        $user->save(false, ['totp_last_step']);
    }

    public function completeLogin(): bool
    {
        if (!$this->validate()) {
            return false;
        }

        $user = $this->getPendingUser();
        if ($user === null) {
            return false;
        }

        Yii::$app->session->remove('auth.pending_2fa_user_id');

        return Yii::$app->user->login($user, 3600 * 8);
    }

    private function getPendingUser(): ?object
    {
        if ($this->user !== null) {
            return $this->user;
        }

        $userId = Yii::$app->session->get('auth.pending_2fa_user_id');
        if ($userId === null) {
            return null;
        }

        $identityClass = Yii::$app->user->identityClass;
        $this->user = $identityClass::findIdentity($userId);

        return $this->user;
    }
}
