<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Hyperf\Contract\ConfigInterface;
use Hyperf\Redis\RedisFactory;
use Hyperf\Redis\RedisProxy;

/**
 * 会话存储：Redis Hash sc:session:{sid} = {req_key, res_key, binding, expires_at, created_at}。
 *
 * Worker 内缓存热点会话；binding 仅在 key 仍存在时写入，之后不可更改。
 */
class SessionStore
{
    /**
     * 仅当会话 Hash 仍存在时写入 binding，并返回最终生效值。
     * key 已过期 / 被删时返回 false，避免 HSETNX 重建出没有 TTL 的孤儿 key。
     */
    private const BIND_SCRIPT = <<<'LUA'
if redis.call('EXISTS', KEYS[1]) == 0 then
    return false
end
local current = redis.call('HGET', KEYS[1], 'binding')
if current ~= false and current ~= nil and current ~= '' then
    return current
end
redis.call('HSET', KEYS[1], 'binding', ARGV[1])
return ARGV[1]
LUA;

    /**
     * @var array<string, Session>
     */
    private array $local = [];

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

        $session = new Session($sid, $reqKey, $resKey, null, $expiresAt);
        $this->remember($session);

        return $session;
    }

    public function find(string $sid): ?Session
    {
        if (! preg_match('/^[a-f0-9]{32}$/', $sid)) {
            return null;
        }

        $cached = $this->recall($sid);
        if ($cached !== null) {
            return $cached;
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
        $session = new Session($sid, $reqKey, $resKey, $binding, $expiresAt);
        $this->remember($session);

        return $session;
    }

    /**
     * 首次绑定 "{门户}:{用户}"，返回会话最终生效的绑定值。
     * 会话已失效时返回 null。
     */
    public function bind(Session $session, string $binding): ?string
    {
        if ($session->binding !== null) {
            return $session->binding;
        }

        $result = $this->redis()->eval(self::BIND_SCRIPT, [$this->key($session->sid), $binding], 1);
        if ($result === false || $result === null || $result === '') {
            $this->forget($session->sid);

            return null;
        }

        $bound = (string) $result;
        $this->remember(new Session(
            $session->sid,
            $session->reqKey,
            $session->resKey,
            $bound,
            $session->expiresAt,
        ));

        return $bound;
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

    protected function recall(string $sid): ?Session
    {
        if (! $this->localCacheEnabled()) {
            return null;
        }

        $session = $this->local[$sid] ?? null;
        if (! $session instanceof Session) {
            return null;
        }

        if ($session->expiresAt <= time()) {
            $this->forget($sid);

            return null;
        }

        unset($this->local[$sid]);
        $this->local[$sid] = $session;

        return $session;
    }

    protected function remember(Session $session): void
    {
        if (! $this->localCacheEnabled()) {
            return;
        }

        unset($this->local[$session->sid]);
        $this->local[$session->sid] = $session;

        $max = max(1, (int) $this->config->get('secure_channel.local_cache_max', 4096));
        while (count($this->local) > $max) {
            $oldest = array_key_first($this->local);
            if ($oldest === null) {
                break;
            }
            unset($this->local[$oldest]);
        }
    }

    protected function forget(string $sid): void
    {
        unset($this->local[$sid]);
    }

    protected function localCacheEnabled(): bool
    {
        return (bool) $this->config->get('secure_channel.local_cache', true);
    }
}
