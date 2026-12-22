<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Hyperf\Contract\ConfigInterface;
use Hyperf\Redis\RedisFactory;
use Hyperf\Redis\RedisProxy;

/**
 * 会话存储：Redis Hash sc:session:{sid} = {req_key, res_key, binding, expires_at, created_at}。
 *
 * binding 在首次鉴权请求时用 HSETNX 写入，之后不可更改。
 */
class SessionStore
{
    public function __construct(
        protected ConfigInterface $config,
        protected RedisFactory $redisFactory,
    ) {
    }

    public function create(string $reqKey, string $resKey): Session
    {
        $sid = bin2hex(random_bytes(16));
        $now = time();
        $expiresAt = $now + $this->ttl();
        $key = $this->key($sid);

        $redis = $this->redis();
        $redis->multi();
        $redis->hMSet($key, [
            'req_key' => base64_encode($reqKey),
            'res_key' => base64_encode($resKey),
            'expires_at' => $expiresAt,
            'created_at' => $now,
        ]);
        $redis->expireAt($key, $expiresAt);
        $redis->exec();

        return new Session($sid, $reqKey, $resKey, null, $expiresAt);
    }

    public function find(string $sid): ?Session
    {
        if (! preg_match('/^[a-f0-9]{32}$/', $sid)) {
            return null;
        }

        $data = $this->redis()->hGetAll($this->key($sid));
        if (! is_array($data) || ! isset($data['req_key'], $data['res_key'], $data['expires_at'])) {
            return null;
        }

        $expiresAt = (int) $data['expires_at'];
        if ($expiresAt <= time()) {
            return null;
        }

        $reqKey = base64_decode((string) $data['req_key'], true);
        $resKey = base64_decode((string) $data['res_key'], true);
        if ($reqKey === false || $resKey === false) {
            return null;
        }

        $binding = isset($data['binding']) && $data['binding'] !== '' ? (string) $data['binding'] : null;

        return new Session($sid, $reqKey, $resKey, $binding, $expiresAt);
    }

    /**
     * 首次绑定 "{门户}:{用户}"，返回会话最终生效的绑定值。
     */
    public function bind(Session $session, string $binding): string
    {
        if ($session->binding !== null) {
            return $session->binding;
        }

        $key = $this->key($session->sid);
        $redis = $this->redis();
        if ($redis->hSetNx($key, 'binding', $binding)) {
            return $binding;
        }

        return (string) $redis->hGet($key, 'binding');
    }

    public function ttl(): int
    {
        return max(60, (int) $this->config->get('secure_channel.ttl', 7200));
    }

    protected function key(string $sid): string
    {
        return $this->config->get('secure_channel.key_prefix', 'sc:session:') . $sid;
    }

    protected function redis(): RedisProxy
    {
        return $this->redisFactory->get((string) $this->config->get('secure_channel.redis_pool', 'default'));
    }
}
