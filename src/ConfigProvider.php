<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Goletter\Secure\Command\SecureChannelKeygenCommand;

class ConfigProvider
{
    public function __invoke(): array
    {
        return [
            'commands' => [
                SecureChannelKeygenCommand::class,
            ],
            'annotations' => [
                'scan' => [
                    'paths' => [
                        __DIR__,
                    ],
                ],
            ],
            'publish' => [
                [
                    'id' => 'config',
                    'description' => '会话级加密通道（RSA 握手 + AES-256-GCM）配置。',
                    'source' => __DIR__ . '/../publish/secure_channel.php',
                    'destination' => BASE_PATH . '/config/autoload/secure_channel.php',
                ],
            ],
        ];
    }
}
