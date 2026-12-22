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

    // Worker 内缓存会话，减少每请求 Redis HGETALL；多实例各自一份
    'local_cache' => true,
    'local_cache_max' => 4096,

    // 必须走加密通道的路径前缀；未带 X-SC-Session-Id 时返回 428
    'required' => [
        // '/api/admin',
    ],

    // 始终跳过加密通道（握手必须列入，否则 required 覆盖其前缀时无法建立会话）
    'except' => [
        // '/api/channel',
    ],

    // 门户：路径前缀 + 鉴权中间件写入的用户 ID 属性，首次请求绑定为 "{门户}:{用户}"
    'portals' => [
        // 'admin' => [
        //     'prefix' => '/api/admin',
        //     'user_attribute' => 'admin_id',
        // ],
    ],

    // exchange 按客户端 IP 限流；exchange <= 0 关闭
    'rate_limit' => [
        'exchange' => (int) env('SC_EXCHANGE_RATE_LIMIT', 30),
        'window' => (int) env('SC_EXCHANGE_RATE_WINDOW', 60),
        'prefix' => 'sc:rl:',
    ],
];
