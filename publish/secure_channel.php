<?php

declare(strict_types=1);

use function Hyperf\Support\env;

/**
 * 会话级加密通道（RSA 握手 + AES-256-GCM）。
 *
 * 生成 RSA 私钥：php bin/hyperf.php secure-channel:keygen
 */
return [
    'enabled' => (bool) env('SC_ENABLED', true),

    // PEM 私钥内容（可用 \n 转义换行），优先于 private_key_path
    'private_key' => (string) env('SC_RSA_PRIVATE_KEY', ''),
    'private_key_path' => (string) env('SC_RSA_PRIVATE_KEY_PATH', BASE_PATH . '/cert/secure_channel.pem'),
    'passphrase' => env('SC_RSA_PASSPHRASE'),

    // 会话有效期（秒），到期后前端需重新握手
    'ttl' => (int) env('SC_SESSION_TTL', 7200),

    'redis_pool' => 'default',
    'key_prefix' => 'sc:session:',

    // 必须走加密通道的路径前缀；未带 X-SC-Session-Id 时返回 428
    'required' => [
        // '/api/admin',
    ],

    // 门户：路径前缀 + 鉴权中间件写入的用户 ID 属性，首次请求绑定为 "{门户}:{用户}"
    'portals' => [
        // 'admin' => [
        //     'prefix' => '/api/admin',
        //     'user_attribute' => 'admin_id',
        // ],
    ],
];
