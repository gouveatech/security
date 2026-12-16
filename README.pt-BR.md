# GouveaTech Security

Biblioteca pequena e independente de frameworks para segurança em PHP 8.1+,
sem dependências de terceiros em tempo de execução. Esta é uma **prévia na
versão v0.1.0**; a API pública ainda pode mudar antes da versão estável 1.0.

- Código-fonte: <https://github.com/gouveatech/security>
- Packagist: <https://packagist.org/packages/gouveatech/security>

## Instalação

Depois que o cadastro no Packagist estiver ativo, instale com:

```sh
composer require gouveatech/security
```

A página do pacote é <https://packagist.org/packages/gouveatech/security>.
A extensão `ext-hash` é obrigatória; `ext-session` só é necessária para o
armazenamento CSRF baseado em sessão PHP.

## Recursos

- Tokens hexadecimais, URL-safe e IDs opacos com aleatoriedade criptográfica.
- Hash, verificação e rehash de senhas pela API nativa do PHP.
- Proteção CSRF com adaptador para sessão PHP e interface de armazenamento.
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
cada exemplo separadamente, como `php examples/csrf-session.php`.

## Segurança e compatibilidade

Leia o [modelo de ameaças](docs/THREAT-MODEL.md) antes de integrar os recursos.
Consulte [SECURITY.md](SECURITY.md) para reportar vulnerabilidades e
[CHANGELOG.md](CHANGELOG.md) para notas de versão.

## Desenvolvimento

```sh
composer install
composer validate --strict
composer test
composer analyse
composer audit --locked
```

O workflow do GitHub Actions executa essas verificações no PHP 8.1 a 8.5.
