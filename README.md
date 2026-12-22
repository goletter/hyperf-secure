# goletter/hyperf-secure

Hyperf 会话级加密通道：RSA 握手下发公钥，前端用 RSA-OAEP(SHA-1) 包裹 `reqKey` / `resKey`，之后请求体用 AES-256-GCM（AAD = sid）加解密。

依赖：PHP >= 8.1、`ext-openssl`、Hyperf ~3.1、`hyperf/redis`、`goletter/hyperf-resource`。

## 安装

```bash
composer require goletter/hyperf-secure
php bin/hyperf.php vendor:publish goletter/hyperf-secure
php bin/hyperf.php secure-channel:keygen
```

### 本地 path 开发

Hyperf 通过 `Composer::getMergedExtra('hyperf')['config']` 收集各**已安装包**的 `extra.hyperf.config`。只在根项目 `autoload.psr-4` 映射源码时，ConfigProvider / 命令不会自动注册。

```json
{
  "require": {
    "goletter/hyperf-secure": "1.1.0"
  },
  "repositories": [
    {
      "type": "path",
      "url": "packages/goletter/hyperf-secure",
      "options": {
        "symlink": true,
        "versions": {
          "goletter/hyperf-secure": "1.1.0"
        }
      }
    }
  ]
}
```

```bash
composer update goletter/hyperf-secure
```

## 接入

### 1. 配置

发布后编辑 `config/autoload/secure_channel.php`。门户绑定示例：

```php
'required' => [
    '/api/admin',
],
// 握手路径必须排除，否则 required 覆盖其前缀时无法建立会话
'except' => [
    '/api/channel',
],
'portals' => [
    'admin' => [
        'prefix' => '/api/admin',
        'user_attribute' => 'admin_id',
    ],
],
```

环境变量：`SC_ENABLED`、`SC_RSA_PRIVATE_KEY`、`SC_RSA_PRIVATE_KEY_PATH`、`SC_RSA_PASSPHRASE`、`SC_SESSION_TTL`、`SC_EXCHANGE_RATE_LIMIT`、`SC_EXCHANGE_RATE_WINDOW`。

会话默认缓存在 Worker 内存中（`local_cache`）。`exchange` 按客户端 IP 限流，默认 60 秒内 30 次。

### 2. 中间件

`config/autoload/middlewares.php`：

```php
// 解密请求 / 加密响应 data（须在 Cors 之后、ResponseFormat 之前）
Goletter\Secure\Middleware\SecureChannelMiddleware::class,

// 鉴权之后：会话首次绑定 门户:用户
Goletter\Secure\Middleware\SecureChannelBindMiddleware::class,
```

CORS 需放行请求头 `X-SC-Session-Id`。

### 3. 握手路由

本包提供 `Goletter\Secure\Controller\ChannelController`。若项目使用 goletter 资源网关（`/{resource}/{action}` → `App\Controller\Api\V{n}\{Resource}Controller`），在应用侧放一个薄封装，把动作声明在版本控制器上：

```php
namespace App\Controller\Api\V1;

use App\Controller\AbstractController;
use Goletter\Resource\Resource;
use Goletter\Secure\Controller\ChannelController as SecureChannelController;
use Hyperf\HttpServer\Contract\RequestInterface;

class ChannelController extends AbstractController
{
    public function __construct(protected SecureChannelController $channel)
    {
    }

    public function handshake(): Resource
    {
        return $this->channel->handshake();
    }

    public function exchange(RequestInterface $request): Resource
    {
        return $this->channel->exchange($request);
    }
}
```

其它项目也可直接把路由指到包内控制器。

## 协议

1. `POST /api/channel/handshake` → `key_id`、`public_key`（SPKI DER Base64）、`wrap_alg=RSA-OAEP-SHA1`、`cipher=AES-256-GCM`
2. 前端生成两把互不相同的 32 字节密钥，RSA-OAEP 包裹后 `POST /api/channel/exchange`，得到 `sid`。超限返回 429
3. 业务请求带 `X-SC-Session-Id: {sid}`，body 为 `{iv, ct}`；响应 `data` 同样加密，`encrypted: true`

PHP `openssl` 的 OAEP 固定 SHA-1，前端 `importKey` 须指定 `hash: 'SHA-1'`。
