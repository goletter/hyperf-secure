<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Goletter\Secure\Exception\RateLimitedException;
use Hyperf\Contract\ConfigInterface;
use Hyperf\Redis\RedisFactory;
use Hyperf\Redis\RedisProxy;

/**
 * exchange 固定窗口限流：每次请求都会做两次 RSA-2048 解包，按客户端 IP 限制频率。
 */
class ExchangeRateLimiter
{
    private const HIT_SCRIPT = <<<'LUA'
local hits = redis.call('INCR', KEYS[1])
if hits == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return hits
LUA;

    public function __construct(
        protected ConfigInterface $config,
        protected RedisFactory $redisFactory,
    ) {
    }

    public function hit(string $clientIp): void
    {
        $max = (int) $this->config->get('secure_channel.rate_limit.exchange', 30);
        if ($max <= 0) {
            return;
        }

        $window = max(1, (int) $this->config->get('secure_channel.rate_limit.window', 60));
        $ip = $clientIp !== '' ? $clientIp : '0.0.0.0';
        $key = $this->prefix() . 'exchange:' . $ip;
        $hits = (int) $this->redis()->eval(self::HIT_SCRIPT, [$key, (string) $window], 1);

        if ($hits > $max) {
            throw new RateLimitedException('Too many exchange attempts');
        }
    }

    protected function prefix(): string
    {
        return (string) $this->config->get('secure_channel.rate_limit.prefix', 'sc:rl:');
    }

    protected function redis(): RedisProxy
    {
        return $this->redisFactory->get((string) $this->config->get('secure_channel.redis_pool', 'default'));
    }
}
