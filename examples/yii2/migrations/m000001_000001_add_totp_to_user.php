<?php

declare(strict_types=1);

use yii\db\Migration;

/**
 * Adds TOTP Two-Factor Authentication columns to the user table.
 *
 * Includes totp_last_step to prevent OTP replay within the same 30-second window.
 */
class m000001_000001_add_totp_to_user extends Migration
{
    public function safeUp(): void
    {
        $this->addColumn('{{%user}}', 'totp_secret', $this->string(64)->null());
        $this->addColumn('{{%user}}', 'totp_enabled', $this->boolean()->notNull()->defaultValue(false));
        $this->addColumn('{{%user}}', 'totp_last_step', $this->bigInteger()->null());
    }

    public function safeDown(): void
    {
        $this->dropColumn('{{%user}}', 'totp_last_step');
        $this->dropColumn('{{%user}}', 'totp_enabled');
        $this->dropColumn('{{%user}}', 'totp_secret');
    }
}
