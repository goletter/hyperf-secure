<?php

declare(strict_types=1);

namespace Goletter\Secure;

final class Session
{
    public function __construct(
        public readonly string $sid,
        public readonly string $reqKey,
        public readonly string $resKey,
        public readonly ?string $binding,
        public readonly int $expiresAt,
    ) {
    }
}
