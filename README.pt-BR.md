# GouveaTech Security

Biblioteca pequena e independente de frameworks para segurança em PHP 8.1+,
sem dependências de terceiros em tempo de execução. A versão `0.2.0` é source-available; a
`0.1.1` publicada continua sob os termos MIT originais. Como as versões são `0.x`, a API
pública ainda pode evoluir antes da `1.0.0`.

- Código-fonte: <https://github.com/gouveatech/security>
- Packagist: <https://packagist.org/packages/gouveatech/security>

## Instalação

Instale o pacote oficial pelo Packagist:

```sh
composer require gouveatech/security:^0.2.0
```

A página do pacote é <https://packagist.org/packages/gouveatech/security>.
A extensão `ext-hash` é obrigatória; `ext-session` só é necessária para o
armazenamento CSRF baseado em sessão PHP. Os middlewares PSR-15 precisam de
`psr/http-message`, `psr/http-server-middleware` e de uma fábrica de respostas
PSR-17 (por exemplo `nyholm/psr7`); instale-os só se usar os middlewares.

## Recursos

- Tokens hexadecimais, URL-safe e IDs opacos com aleatoriedade criptográfica.
- Hash, verificação e rehash de senhas pela API nativa do PHP.
- Proteção CSRF com adaptador para sessão PHP e interface de armazenamento.
- Middleware CSRF PSR-15 para tokens em cabeçalho, formulário e JSON.
- Middleware CORS PSR-15 com comparação exata de origens e políticas validadas.
- URLs assinadas com HMAC: validade, rotação de chaves, finalidade, tenant, método e host.
- Assinatura e verificação HMAC com SHA-2.
- Perfis de cabeçalhos HTTP de segurança e opções validadas de cookies.
- Sem dependência de framework ou dependências de terceiros em tempo de execução.

## Início rápido

### Tokens

```php
use GouveaTech\Security\Token\TokenGenerator;

$tokens = new TokenGenerator();
$token = $tokens->urlSafe();
if (TokenGenerator::matches($token, $_POST['token'] ?? null)) {
    // Continue com a validação específica da aplicação.
}
```

Por padrão, os tokens contêm 32 bytes aleatórios. `hex()` retorna texto
hexadecimal; `urlSafe()` e `opaqueId()` retornam Base64URL sem preenchimento.
Nunca registre tokens bearer em logs nem os coloque em URLs.

### Senhas

```php
use GouveaTech\Security\Password\PasswordHasher;

$hasher = new PasswordHasher();
$hash = $hasher->hash($password); // Armazene somente o hash.

if ($hasher->verify($senhaInformada, $hash)) {
    if ($hasher->needsRehash($hash)) {
        $hash = $hasher->hash($senhaInformada);
        // Persista o novo hash após autenticação bem-sucedida.
    }
}
```

`PASSWORD_DEFAULT` é usado por padrão. Argon2id pode ser selecionado
explicitamente quando disponível no PHP: `new PasswordHasher('argon2id')`.

### CSRF

```php
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\NativeSessionCsrfTokenStore;

// A aplicação deve iniciar e configurar a sessão antes.
$csrf = new CsrfProtector(new NativeSessionCsrfTokenStore());
$token = $csrf->issueToken();
```

Escape `$token` ao renderizá-lo em um formulário HTML. Verifique-o em toda
requisição que altera estado e mantenha `GET` sem efeitos colaterais. A validade
padrão é de duas horas; até 64 tokens de formulários abertos são mantidos. A
verificação não consome o token. Um armazenamento próprio pode implementar
`CsrfTokenStoreInterface`; seu `add()` deve remover tokens expirados de forma
atômica, remover os que expiram primeiro ao atingir o limite e armazenar o novo
token.

### Middleware CSRF (PSR-15)

```php
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Http\Csrf\CsrfMiddleware;
use GouveaTech\Session\Contract\SessionManagerInterface;
use GouveaTech\Session\Csrf\SessionCsrfTokenStore;

// Depois do middleware de sessão: um protetor por requisição, ligado à sessão dela.
$csrf = new CsrfMiddleware(
    static fn ($request) => new CsrfProtector(new SessionCsrfTokenStore(
        $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE),
    )),
    $fabricaDeRespostasPsr17,
);
```

Todo método, exceto `GET`, `HEAD` e `OPTIONS`, exige token, lido do cabeçalho
`X-CSRF-Token`, do campo `_token` do formulário (o campo que o Form Builder
GouveaTech gera) ou do campo `_token` no nível superior de um corpo JSON. O
middleware recusa com um `403` genérico e nunca armazenado em cache:

- token ausente, inválido ou expirado;
- token repetido na mesma fonte, ou que não seja uma única string;
- tokens diferentes em fontes diferentes (o mesmo token em duas fontes é aceito);
- token na query string;
- `GET`, `HEAD` ou `OPTIONS` com `_method` ou cabeçalho do tipo
  `X-HTTP-Method-Override`, que uma camada posterior poderia transformar numa
  requisição que altera estado;
- requisição de navegador marcada com `Sec-Fetch-Site: cross-site`.

`CsrfOptions` troca os nomes do cabeçalho e dos campos, desliga o JSON e ativa
uma verificação opcional de `Origin` (`checkOrigin: true` e `trustedOrigins`).
Use `onFailure` para montar a própria resposta a partir de um
`CsrfFailureReason`.

Parâmetros duplicados são detectados no corpo bruto quando ele é posicionável
e tem no máximo `maxInspectedBodyBytes` (1 MiB por padrão), em corpos
urlencoded e JSON. Em multipart, streams não posicionáveis ou corpos maiores,
só existe o corpo já interpretado, no qual o PHP manteve a última duplicata;
esse valor ainda precisa ser um token válido. O token não é consumido: isto é
proteção CSRF, não idempotência nem proteção contra replay.

### Middleware CORS (PSR-15)

```php
use GouveaTech\Security\Http\Cors\CorsMiddleware;
use GouveaTech\Security\Http\Cors\CorsPolicy;

$cors = new CorsMiddleware(new CorsPolicy(
    allowedOrigins: ['https://app.example.com'],
    allowedMethods: ['GET', 'POST', 'PUT'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
    exposedHeaders: ['X-Request-Id'],
    allowCredentials: true,
    maxAge: 600,
), $fabricaDeRespostasPsr17);
```

As origens são comparadas de forma exata: sem padrões nem curingas de
subdomínio, e a origem da requisição só é devolvida se estiver na lista.
`CorsPolicy` recusa `*` com credenciais, `null`, cabeçalhos com curinga,
`Set-Cookie` como cabeçalho exposto, `TRACE`/`CONNECT` e origens que não sejam
`esquema://host[:porta]` exatos. Use `CorsPolicy::allowAnyOrigin()` para uma API
pública sem credenciais. O próprio middleware responde ao preflight (`204`
quando permitido, `403` caso contrário) e sempre acrescenta `Vary: Origin`.
CORS só controla o que scripts podem ler: mantenha autenticação e CSRF nos
endpoints que alteram estado.

### URLs assinadas

```php
use GouveaTech\Security\SignedUrl\SigningKey;
use GouveaTech\Security\SignedUrl\SigningKeyring;
use GouveaTech\Security\SignedUrl\UrlSigner;

$assinador = new UrlSigner(new SigningKeyring(
    new SigningKey('2027-01', $segredoAtual),    // assina
    new SigningKey('2026-12', $segredoAnterior), // continua verificando até as URLs dela expirarem
));
$url = $assinador->sign('https://files.example.com/invoices/42?format=pdf', 'invoice.download', 600, 'GET', $tenantId, bindHost: true);

$status = $assinador->verifyRequest($request, 'invoice.download', $tenantId);
if (!$status->isValid()) { /* 403, ou 410 para VerificationStatus::Expired */ }
```

A assinatura HMAC-SHA256 cobre o método, o caminho, todos os parâmetros, a
finalidade, o tenant, a validade, o identificador da chave e, com `bindHost`, o
esquema e o host. Finalidade e tenant não aparecem na URL. A URL precisa ser
canônica: sem fragmento, segmentos `.`/`..`, barra invertida, `+` na query,
percent-encoding minúsculo ou desnecessário, `%2F` no caminho, parâmetros sem
valor ou repetidos (inclusive nomes que o PHP fundiria, como `a.b` e `a_b`).
Parâmetros iniciados por `gt_` são reservados. Uma URL assinada pode ser usada
quantas vezes for até expirar; uso único exige um armazenamento compartilhado
com consumo atômico, que este pacote não oferece. Com `gouveatech/multitenant`,
passe `TenantId::canonicalValue()` como tenant.

### HMAC

```php
use GouveaTech\Security\Crypto\Hmac;

$chave = random_bytes(32); // Mantenha a chave secreta em configuração segura.
$assinatura = Hmac::sign('sha256', $mensagem, $chave);
$valida = Hmac::verify('sha256', $mensagem, $assinatura, $chave);
```

Somente SHA-256, SHA-384 e SHA-512 são aceitos. HMAC oferece integridade e
autenticidade, não criptografia. Assine uma mensagem canônica que inclua o
contexto, destinatário e dados de validade exigidos pela aplicação.

### Cabeçalhos HTTP e cookies

```php
use GouveaTech\Security\Http\SecurityHeaders;
use GouveaTech\Security\Http\CookieOptions;

$headers = SecurityHeaders::recommended()
    ->withContentSecurityPolicy("default-src 'self'; object-src 'none'")
    ->withStrictTransportSecurity(31536000);

$opcoesDoCookie = (new CookieOptions())->toArray();
```

Os builders retornam valores; a aplicação decide quando enviá-los. Revise a
CSP com a aplicação antes de ativá-la. Adicione HSTS somente quando HTTPS for
permanente para o host e os subdomínios envolvidos.

## Exemplos executáveis

Depois de instalar as dependências de desenvolvimento, execute `composer test`;
a suíte executa todos os arquivos de `examples/`. Também é possível executar
cada exemplo separadamente, como `php examples/signed-urls.php` ou
`php examples/csrf-middleware.php`. Os exemplos também rodam a partir de
`vendor/gouveatech/security/examples/` num projeto que instalou o pacote.

## Segurança e compatibilidade

Leia o [modelo de ameaças](docs/THREAT-MODEL.md) e as
[notas de arquitetura](docs/ARCHITECTURE.md) antes de integrar os recursos; as
notas para agentes de IA estão em [docs/ai/README.md](docs/ai/README.md).
Consulte [SECURITY.md](SECURITY.md) para reportar vulnerabilidades e
[CHANGELOG.md](CHANGELOG.md) para notas de versão.

## Desenvolvimento

```sh
composer install
composer check   # validação, lint, testes, análise e auditoria
php scripts/consumer-check.php
php scripts/minimal-check.php
php scripts/session-integration.php ../session
```

O workflow do GitHub Actions executa essas verificações no PHP 8.1 a 8.5, em
Ubuntu e Windows, instala o pacote em consumidores Composer isolados com e sem
os pacotes PSR e roda a integração com a candidata `gouveatech/session` e os
pacotes publicados do framework.

## Licença

O release 0.2.0 é source-available sob a licença MIT, a Commons Clause 1.0 e o adendo GouveaTech de integração comercial e atribuição 1.0. Permite uso, estudo, modificação, redistribuição gratuita e integração em software comercial e SaaS pago com funcionalidade independente substancial, inclusive quando a biblioteca contribui substancialmente para o valor do produto. Continua restrita a venda ou hospedagem da própria biblioteca ou de pacote renomeado ou alterado superficialmente que seja essencialmente equivalente. Preserve os avisos originais e identifique corretamente a autoria. O release 0.1.1 continua sob os termos originais. Esta não é uma licença Open Source aprovada pela OSI. Consulte [LICENSE](LICENSE).
