# GT-FRAMEWORK-027 — Auditoria independente de Security 0.1.1

> **Retomada**
> - Session 0.1.1 foi aprovada em `12b3f964befa51eaf31ab8ce37993c92666e236f`; Security corrigida no commit funcional `18db30772f46005cdc966188d589096e93390fa4`.
> - Cinco defeitos de segurança/contrato foram reproduzidos e corrigidos; a integração usou Session por SHA fixo e dependências públicas estáveis.
> - CI final Security: [run 51147393949](https://github.com/gouveatech/security/actions/runs/51147393949), 19/19 verde; relatório Session no commit `7299c48` passou em [run 51148290214](https://github.com/gouveatech/session/actions/runs/51148290214), 20/20 verde.
> - Próximo passo: revisar e publicar este relatório, confirmar CI documental Security e liberar ambas as reservas.

## Veredito

**SECURITY 0.1.1 APROVADA NA AUDITORIA INDEPENDENTE** no SHA funcional `18db30772f46005cdc966188d589096e93390fa4`. Os defeitos reproduzíveis foram corrigidos com regressões; os contratos públicos existentes continuam compatíveis. A CI final e a integração reproduzível com Session, Authentication 0.1.1 e Form Builder 0.1.0 passaram.

## Escopo e referências

- Candidata recebida: `b7fd515cf185af501ffde041c86e1641896447c2`; os commits posteriores até `cdad6b0578adf60054a759461ec6d982768229ad` só alteraram documentação de execução e limpeza de temporários.
- Código funcional corrigido: `18db30772f46005cdc966188d589096e93390fa4`.
- Verificação de consumidor e pin da integração: `db954126e701f76a9eb41d713843b5de5b9897e6`.
- Candidata Session auditada: `12b3f964befa51eaf31ab8ce37993c92666e236f`.
- Revisados middleware CSRF/CORS, origem HTTP, URL signer, keyring, HMAC, limites e contratos, testes adversariais, exemplos, documentação, Composer e workflow. Reutilizei as evidências válidas do relatório `GT-FRAMEWORK-025-SECURITY.md`.
- A integração anterior consumia Session por `main`; esta auditoria eliminou essa ambiguidade e arquiva o commit funcional fixo acima. Nenhum banco ou serviço de produção foi acessado.

## Achados e correções

### 1. Divergência entre corpo bruto e corpo interpretado no CSRF

**Reprodução:** com corpo urlencoded inspecionável, um `parsedBody` divergente podia fornecer um token válido mesmo quando o corpo bruto continha outro token ou nenhum. Em JSON, `{}` ou JSON malformado podia cair no `parsedBody` e aceitar um token que não estava no corpo. Um `parsedBody` objeto com propriedade privada `_token` lançava `Error` durante o acesso.

**Correção:** urlencoded e JSON passam a usar os bytes brutos como fonte autoritativa sempre que a stream é seekable e está dentro do limite. Divergência do token de formulário, JSON inválido, Content-Type duplicado ou ambíguo e propriedades de token inacessíveis são recusados. A leitura de propriedades de objetos usa apenas propriedades públicas enumeradas, sem invocar `__get`. Quando o corpo não pode ser inspecionado, mantém-se o fallback documentado ao parsed body, que ainda precisa conter token válido.

**Regressões:** divergência em corpo urlencoded; token interpretado ausente do corpo; JSON vazio ou inválido com parsed token injetado; Content-Type conflitante; objeto com token privado. Os testes verificam recusa sem chamar handler e ausência de exceção não tratada.

### 2. Segredo de SigningKey exposto por `var_export()`

**Reprodução:** `var_export()` ignorava `__debugInfo()` e imprimia o conteúdo da propriedade privada `secret`, ao contrário do que já ocorria em `print_r()` e `var_dump()`.

**Correção:** o segredo deixou de ser propriedade exportável e fica capturado por uma closure privada imutável. O accessor interno preserva a API de uso e a serialização continua proibida. A documentação limita a garantia: reflexão arbitrária, inspeção de memória ou runtime comprometido permanecem fora dessa proteção.

**Regressão:** o teste de SigningKey confirma que `var_export()`, `print_r()` e `var_dump()` não contêm a chave sintética e que `serialize()` continua recusado.

### 3. Origem IPv6 inválida aceitável

**Reprodução:** a expressão regular aceitava `https://[::::]` como origem canônica, embora o conteúdo entre colchetes não fosse um endereço IPv6.

**Correção:** o conteúdo de origem IPv6 entre colchetes agora é validado como IPv6 real antes de aceitar configuração ou requisição. A validação de IPv6 canônico válido continua coberta.

### 4. URL assinada com camada de percent encoding dupla

**Reprodução:** URLs como `/a%252F..%252Fadmin` passavam na assinatura/verificação, embora um roteador ou proxy que decodifique mais uma vez possa reinterpretar delimitadores no caminho. O mesmo problema podia alterar separadores de query em camadas posteriores.

**Correção:** `%25` é recusado tanto em path quanto em query, impedindo que um segundo decoder crie uma nova sequência de escape. O README e o threat model registram esse contrato.

**Regressões:** valores com delimitadores de caminho e query duplamente codificados agora são `Malformed`; o conjunto anterior de casos de canonicalização, host, método, tenant, finalidade, expiração, rotação e HMAC permanece verde.

### 5. Faixa de PHP mais ampla que a matriz homologada

`^8.1` permitia que Composer resolvesse a biblioteca em futuras versões 8.x não testadas. O requisito e o lock foram limitados a `>=8.1 <8.6`, correspondente à matriz homologada PHP 8.1–8.5.

## Compatibilidade e integração

- A assinatura do construtor e o accessor de `SigningKey` permanecem iguais. Não houve alterações incompatíveis nas interfaces PSR-15/PSR-7 ou nos contratos de CSRF, CORS e URL signer.
- Authentication `v0.1.1` e Form Builder `v0.1.0` foram instalados no consumidor por ZIP público do Packagist. Source e dist coincidiram, respectivamente, em `07cb1325df421285873ee3696f4427ee2582ca00` e `c9b90a7c702f19136037cbb941fca31944bd1074`.
- A integração arquivou Security `18db307…` e Session `12b3f96…` em ZIPs exatos, e resolveu Core, HTTP, MVC, Authorization, Multitenant, DataLayer, Persistence, Cache, Encryption, Authentication e Form Builder por versões públicas estáveis.
- O consumidor passou nos 19 cenários de Session/CSRF/CORS/autenticação/autorização/tenant/criptografia/links assinados, no quickstart público do Form Builder e no Composer audit. Smoke e quickstart passaram com autoload padrão e classmap autoritativo.
- `scripts/consumer-check.php` passou com exemplos em ambos os modos de autoload. `scripts/minimal-check.php` também passou sem pacotes PSR opcionais.

## Testes e qualidade

- PHPUnit local, PHP 8.5.13: **159 testes, 585 asserções, sem falhas ou skips**.
- PHPStan no nível máximo, sem baseline: sem erros.
- PHP lint integral: passou.
- `composer validate --strict`: válido.
- `composer audit --locked` online, tanto no pacote quanto no consumidor integrado: nenhum advisory.
- Code Audit `scan --changed`: zero achados. `git-meta`: zero achados nos commits enviados.
- `git diff --check`: limpo.
- CI final [run 51147393949](https://github.com/gouveatech/security/actions/runs/51147393949), commit `db954126e701f76a9eb41d713843b5de5b9897e6`: **19/19 jobs verdes**. Inclui PHP 8.1–8.5 em Ubuntu/Windows, consumidores e instalação mínima em PHP 8.1/8.5, integração Session fixada em PHP 8.1/8.5 em ambos os sistemas, Code Audit e git-meta.
- Session: código funcional [run 51140055269](https://github.com/gouveatech/session/actions/runs/51140055269), **20/20 jobs verdes**, incluindo Redis 7.4, MySQL 8.4 e PostgreSQL 17 sem skips obrigatórios. O relatório de integração atualizado no commit `7299c48` passou em [run 51148290214](https://github.com/gouveatech/session/actions/runs/51148290214), **20/20 jobs verdes**.

## Limites comprovados

- Duplicatas não podem ser inspecionadas em corpos multipart, streams não seekable ou corpos acima de `maxInspectedBodyBytes`; nesses caminhos o parsed body ainda exige um token CSRF válido. A aplicação deve usar um parser consistente e preservar limites adequados.
- Tokens CSRF e URLs assinadas continuam reutilizáveis até expirar. Uso único requer store compartilhado com consumo atômico, fora do contrato atual.
- A verificação de Origin depende da URI pública correta quando há proxy que termina TLS; `trustedOrigins` é a configuração explícita para esse caso.
- CORS limita leitura por scripts de navegador; não autentica nem autoriza requisições.
- URLs assinadas são bearer links. Quem obtiver um link pode usá-lo até expirar; isso permanece documentado.

## Alterações desta auditoria

- `src/Http/Csrf/CsrfMiddleware.php`, `src/Http/Csrf/RequestBody.php`, `src/Http/Origin.php`
- `src/SignedUrl/SigningKey.php`, `src/SignedUrl/UrlSigner.php`
- regressões em `tests/Unit/Http/CsrfMiddlewareTest.php`, `tests/Unit/Http/CorsMiddlewareTest.php` e `tests/Unit/SignedUrl/UrlSignerTest.php`
- `composer.json`, `composer.lock`, README, arquitetura, threat model, integração pinada, workflow e este relatório

Nenhuma tag, GitHub Release, publicação no Packagist ou alteração de produção foi feita nesta missão.
