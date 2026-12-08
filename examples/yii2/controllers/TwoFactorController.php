<?php

declare(strict_types=1);

namespace app\controllers;

use App\TotpService;
use app\models\OtpVerificationForm;
use Yii;
use yii\filters\AccessControl;
use yii\filters\VerbFilter;
use yii\web\Controller;
use yii\web\Response;

/**
 * Reference Yii2 controller for enrolling and verifying TOTP 2FA.
 */
class TwoFactorController extends Controller
{
    public function behaviors(): array
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'rules' => [
                    [
                        'actions' => ['verify'],
                        'allow' => true,
                        'roles' => ['?'],
                    ],
                    [
                        'actions' => ['setup', 'disable'],
                        'allow' => true,
                        'roles' => ['@'],
                    ],
                ],
            ],
            'verbs' => [
                'class' => VerbFilter::class,
                'actions' => [
                    'disable' => ['POST'],
                ],
            ],
        ];
    }

    public function actionSetup(): string|Response
    {
        $user = Yii::$app->user->identity;
        $totp = new TotpService();
        $session = Yii::$app->session;

        $pendingSecret = $session->get('auth.setup_totp_secret');
        if (!is_string($pendingSecret) || $pendingSecret === '') {
            $pendingSecret = $totp->generateSecret();
            $session->set('auth.setup_totp_secret', $pendingSecret);
        }

        if (Yii::$app->request->isPost) {
            $code = (string) Yii::$app->request->post('code', '');
            $step = $totp->verifyCodeWithStep($pendingSecret, $code);

            if ($step !== null) {
                $user->totp_secret = $pendingSecret;
                $user->totp_enabled = 1;
                $user->totp_last_step = $step;
                $user->save(false, ['totp_secret', 'totp_enabled', 'totp_last_step']);

                $session->remove('auth.setup_totp_secret');
                Yii::$app->session->setFlash('success', 'Two-factor authentication has been enabled.');

                return $this->redirect(['setup']);
            }

            Yii::$app->session->setFlash('error', 'Verification code did not match. Please try again.');
        }

        return $this->render('setup', [
            'secret' => $pendingSecret,
            'otpAuthUri' => $totp->getProvisioningUri(
                secret: $pendingSecret,
                accountName: (string) ($user->email ?? $user->username),
                issuer: Yii::$app->name,
            ),
            'isEnabled' => (bool) $user->totp_enabled,
        ]);
    }

    public function actionVerify(): string|Response
    {
        if (!Yii::$app->user->isGuest) {
            return $this->goHome();
        }

        $model = new OtpVerificationForm();
        if ($model->load(Yii::$app->request->post()) && $model->completeLogin()) {
            return $this->goBack();
        }

        return $this->render('verify', ['model' => $model]);
    }

    public function actionDisable(): Response
    {
        $user = Yii::$app->user->identity;
        $user->totp_secret = null;
        $user->totp_enabled = 0;
        $user->totp_last_step = null;
        $user->save(false, ['totp_secret', 'totp_enabled', 'totp_last_step']);

        Yii::$app->session->setFlash('info', 'Two-factor authentication has been disabled.');

        return $this->redirect(['setup']);
    }
}
