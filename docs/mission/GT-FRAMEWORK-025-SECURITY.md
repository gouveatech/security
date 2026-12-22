# GT-FRAMEWORK-025 — Security 0.1.1 (candidata): CSRF PSR-15, CORS e URLs assinadas

> **Retomada**
> - Feito e provado: middleware CSRF PSR-15, middleware CORS com política validada e URLs assinadas com HMAC. A integração entre a Security e a Session candidatas e os pacotes publicados do framework passou. SHA funcional final `b7fd515` (limpeza das checagens sobre o código de `c8ebc8a` e a documentação de `6247bad`). CI [run 51119866130](https://github.com/gouveatech/security/actions/runs/51119866130): 19/19 jobs verdes.
> - Decisões fechadas: versão 0.1.1 aditiva (Authentication 0.1.1 e Form Builder exigem `security ^0.1.0`); pacotes PSR opcionais; tokens CSRF e URLs assinadas não são de uso único.
> - Bloqueio atual: nenhum. A candidata aguarda auditoria independente; não há tag, Release nem Packagist.
> - Próximo passo: auditoria independente das duas candidatas e, depois dela, a missão de release.

**Situação:** candidata publicada no `main` de https://github.com/gouveatech/security, com a CI completa verde. Nenhum sistema de produção foi tocado. Da Session, só o `main` público foi lido na integração; ela tem relatório próprio (`gouveatech/session`, `docs/mission/GT-FRAMEWORK-025-SESSION.md`).

## Commits (identidade oficial, sem coautoria)

| SHA | Conteúdo |
|---|---|
| `7d0bfad43f27501a6d24c7a0fc642aa1b9761e3f` | Middleware CSRF e CORS, URLs assinadas, relógio, testes, exemplos e scripts |
| `c8ebc8a38e8e00c49c05dcc05082346e16d023f6` | Correção: IDs canônicos de tenant do Multitenant nas URLs assinadas |
| `6247badf6123cf1671e9f83a4656fffc0d4b0ce0` | Documentação (README en/pt-BR, CHANGELOG, SECURITY, ameaças, arquitetura, IA) e CI completa |
| `c87af34` | Primeira versão deste relatório |
| `b7fd515cf185af501ffde041c86e1641896447c2` | Limpeza de temporários das checagens e da integração: **SHA funcional final** |

Este relatório entra num commit só de documentação. `docs/mission` é `export-ignore`.

## Decisão de versão (cabe ao proprietário confirmar)

A candidata é **0.1.1**, não 0.2.0. A `gouveatech/authentication` 0.1.1 publicada, a `gouveatech/session` e o Form Builder candidato exigem `gouveatech/security ^0.1.0`. Todas as mudanças são aditivas:

- a assinatura de `CsrfProtector` só ganhou um último parâmetro opcional (`?ClockInterface $clock`);
- nenhum contrato existente mudou.

## Implementações

### CSRF: `Http\Csrf\CsrfMiddleware`, `CsrfOptions` e `CsrfFailureReason`

- **Onde exige token:** todo método fora de `GET`, `HEAD` e `OPTIONS`, inclusive métodos desconhecidos (falha fechado).
- **Fontes do token:** cabeçalho `X-CSRF-Token`, campo `_token` do formulário (o campo `Names::TOKEN_FIELD` do Form Builder) ou campo `_token` no nível superior do JSON. A validação é a do `CsrfProtector::verify()`, com comparação em tempo constante e expiração.
- **O que é recusado:**
  - token ausente, inválido ou expirado;
  - token repetido numa fonte, ou que não seja uma única string (array, número, cabeçalho em lista);
  - tokens diferentes entre fontes;
  - token na query string;
  - `_method` ou cabeçalho de override (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) num método seguro;
  - `Sec-Fetch-Site` diferente de `same-origin`, `same-site` ou `none`.
- **Opcionais:** verificação de `Origin` com origem própria e lista explícita; protetor resolvido por requisição (requisições seguras não abrem sessão); resposta de recusa própria.
- **Resposta padrão:** `403` genérico com `Cache-Control: no-store`.
- **Duplicatas:** são detectadas no corpo bruto antes que o parser do PHP ou o `json_decode()` fiquem só com a última:
  - urlencoded: reproduz o tratamento de nomes do PHP (espaços iniciais, `.` e espaço viram `_`, `nome[...]`);
  - JSON: lista as chaves do objeto de nível superior, com escapes `\u`.
  - Os limites dessa detecção estão documentados (ver Limitações).

### CORS: `Http\Cors\CorsMiddleware` e `CorsPolicy`

- **Origens:** lista exata, sem padrões, sem reflexão de origem fora da lista. `Origin` repetido ou malformado é tratado como ausente.
- **Preflight:** respondido sem chamar o handler (`204` quando permitido, `403` caso contrário), com métodos, cabeçalhos solicitados, credenciais e Max-Age.
- **Respostas comuns:** cabeçalhos expostos; `Vary: Origin` mesclado ao existente, salvo na política pública `*`; os cabeçalhos CORS do handler interno são substituídos.
- **Configurações recusadas:** `*` com credenciais, `*` ou `null` na lista, curingas de subdomínio, origens não canônicas (maiúsculas, caminho, porta padrão, outro esquema), `TRACE`, `CONNECT` e `TRACK`, curinga em cabeçalhos, `Set-Cookie` exposto, Max-Age fora de 0–86400.
- **API pública sem credenciais:** `CorsPolicy::allowAnyOrigin()`.

### URLs assinadas: `SignedUrl\UrlSigner`, `SigningKey`, `SigningKeyring` e `VerificationStatus`

- **O que a assinatura cobre:** HMAC-SHA256 sobre a forma canônica de método, origem (com `bindHost`), caminho, query ordenada, finalidade, tenant, expiração, identificador da chave e o indicador de vínculo ao host.
- **O que vai na URL:** `gt_exp`, `gt_kid`, `gt_h` e `gt_sig`; finalidade e tenant são assinados mas não aparecem.
- **Verificação:** comparação em tempo constante (`Hmac::verify`); relógio injetável; expiração informada só para URLs autênticas.
- **Rotação de chaves:** a chave ativa assina e as anteriores verificam. Chave desconhecida retorna `UnknownKey`.
- **Recusado na assinatura e na verificação:**
  - fragmento, barra invertida, segmentos `.` e `..`, URL relativa ao protocolo;
  - percent-encoding minúsculo ou de caractere não reservado; `%2F` e `%5C` no caminho; caracteres de controle;
  - `+` na query; parâmetro sem valor ou vazio;
  - parâmetros duplicados, inclusive depois da decodificação ou da troca de nomes do PHP (`a.b`, colchetes);
  - parâmetros `gt_` desconhecidos; URL acima de 8192 caracteres.
- **Segredo da chave:** oculto no `var_dump()`/`print_r()`; a serialização é recusada.
- **Requisições PSR-7:** `verifyRequest()` usa a URI e o método da requisição.

### Outros

- `Clock\ClockInterface` e `SystemClock`; `CsrfProtector` aceita o relógio.
- `Http\Origin`: sintaxe estrita de origem.
- `psr/http-message`, `psr/http-server-middleware` e `psr/http-factory` ficaram em `suggest`. O pacote continua sem dependência de runtime além do PHP.

## Defeitos encontrados e corrigidos

Cada um tem teste de regressão ou verificação automática.

1. **URLs assinadas recusavam IDs canônicos do Multitenant (achado pela integração entre candidatas).** `TenantId::canonicalValue()` tem o formato `tipo:id` e chega a 133 caracteres, acima do limite inicial de 128 do tenant. **Correção:** o limite passou a 255 (`c8ebc8a`). **Regressão:** teste com o maior ID canônico.
2. **Os exemplos só rodavam dentro do repositório (anterior à missão).** Eles exigiam `../vendor/autoload.php`. Agora também rodam de `vendor/gouveatech/security/examples/`, o que é provado pelo consumidor isolado com os dois autoloads.
3. **Os testes existentes não passavam no PHPStan máximo (anterior à missão).** Antes só `src` era analisado. Havia `assertTrue(true)`, uma asserção redundante e o tratamento de `session_save_path()` que retorna `false`. A análise agora cobre `src`, `tests`, `examples` e `scripts`, sem baseline.

4. **Temporários deixados pelas checagens.** O smoke de integração apagava o arquivo SQLite enquanto ainda havia objetos segurando a conexão (o arquivo ficava no Windows), e uma checagem que falhava saía antes de remover o projeto temporário. **Correção:** a conexão vive num escopo de função, uma falha vira exceção (o `finally` roda), uma remoção que falha é informada, e o projeto temporário é removido em qualquer saída. **Verificação:** contagem dos arquivos temporários antes e depois da integração e das checagens, sem sobras.

## Testes

- **Local, PHP 8.5.13 e 8.1.25:** 151 testes e 561 asserções, OK, sem pulos.
- **`CsrfMiddlewareTest` (27):**
  - métodos seguros e protegidos; as três fontes; token inválido, curto, vazio e expirado (relógio fixo);
  - resposta genérica e resposta própria; conflitos; arrays, números e cabeçalho em lista;
  - duplicatas no corpo bruto, inclusive `+_token` e `%5Ftoken`; chaves JSON duplicadas, inclusive `_`, sem falso positivo em chave aninhada ou string;
  - token na query; override em método seguro; Fetch Metadata; verificação de `Origin`;
  - posição do stream preservada; corpos grandes e não posicionáveis; opções e campos configuráveis;
  - protetor resolvido só em requisição protegida; opções inválidas.
- **`CorsMiddlewareTest` (34):**
  - origem permitida; 14 origens hostis ou malformadas, inclusive sufixo, prefixo, porta, maiúsculas, caminho, `null`, lista e injeção de cabeçalho;
  - origem repetida; ausência de origem; substituição de cabeçalhos internos e mescla de `Vary`;
  - preflight permitido e 8 preflights negados; métodos conflitantes; `OPTIONS` simples;
  - política pública; 17 políticas inseguras recusadas.
- **`UrlSignerTest` (53):**
  - validade até a expiração; adulteração de cada parte; ordem dos parâmetros;
  - vínculo de finalidade, tenant e método; vínculo de host (troca de host ou esquema, remover ou acrescentar o indicador);
  - rotação e chave desconhecida; 38 URLs ambíguas ou malformadas; URLs que não podem ser assinadas;
  - escopos e prazos inválidos; codificações canônicas aceitas; requisição PSR-7; chaves sem vazamento de segredo.
- **`HttpPipelineTest` (4):** CORS + CSRF + URL assinada no pipeline publicado do Core e do HTTP. Cobre o fluxo de navegador de origem permitida, escritas forjadas e cross-site que nunca chegam à rota, outra origem sem acesso de leitura, e link assinado por tenant e finalidade com expiração (`410`).
- **Integração entre candidatas** (`scripts/session-integration.php`, local e em CI com PHP 8.1 e 8.5 × Ubuntu e Windows): Security e Session candidatas (via `git archive`, versão 0.1.1) com Core, HTTP, MVC, Authentication 0.1.1, Authorization, Multitenant, DataLayer 0.2, Persistence 0.2, Cache e Encryption publicados no Packagist. Os 19 cenários passaram nos dois modos de autoload:
  - o token CSRF fica na sessão distribuída, criptografada e por tenant;
  - login sem token e login cross-site são recusados pelo middleware;
  - o token não existe na sessão de outro tenant;
  - o login rotaciona o identificador, e o token sobrevive à rotação;
  - a autorização vale só no tenant certo;
  - o link assinado vale só para o tenant dele;
  - o preflight de outra origem é recusado;
  - o logout expira o cookie e mata a sessão e o token;
  - os payloads ficam criptografados em repouso;
  - nenhum erro de servidor inesperado.
- **Consumidor isolado** (com os pacotes PSR, todos os exemplos) e **instalação mínima** (sem PSR: as URLs assinadas e as primitivas funcionam, e o exemplo de middleware informa o que falta com código 64, sem erro fatal). Passaram localmente e na CI, com autoload padrão e autoritativo.
- **Qualidade:**
  - PHPStan no nível máximo, sem baseline: sem erros;
  - lint OK; `composer validate --strict` OK;
  - `composer audit --locked` online sem alertas;
  - `git diff --check` limpo;
  - Code Audit e git-meta sem achados em todos os commits.
- **Exceção na análise estática:** `scripts/fixtures/session-integration-smoke.php` fica fora do PHPStan local, porque depende das classes da Session candidata, que não estão nas dependências de desenvolvimento. Ele é executado de verdade pelo job de integração.

## CI final

[Run 51119866130](https://github.com/gouveatech/security/actions/runs/51119866130) no commit `b7fd515` (SHA funcional final): **19/19 jobs verdes**. Antes da correção de limpeza, o [run 51118069849](https://github.com/gouveatech/security/actions/runs/51118069849) no commit `6247bad` também deu 19/19.

- Qualidade em PHP 8.1, 8.2, 8.3, 8.4 e 8.5 × Ubuntu e Windows (10 jobs): `composer check` (validate, lint, PHPUnit, PHPStan, audit), `git diff --check` e worktree limpa. O workflow anterior rodava só em Ubuntu.
- Consumidor Composer e instalação mínima em PHP 8.1 e 8.5 × Ubuntu e Windows (4 jobs).
- Integração com a Session candidata (`main`) em PHP 8.1 e 8.5 × Ubuntu e Windows (4 jobs).
- Code Audit v1.1.0 e git-meta (1 job, novo neste repositório).

## Limitações reais

- **Detecção de duplicatas CSRF:** só funciona com corpo urlencoded ou JSON, posicionável e com até `maxInspectedBodyBytes` (1 MiB por padrão). Em multipart, stream não posicionável ou corpo maior, o PHP já guardou só a última duplicata, e esse valor ainda precisa ser um token válido. Isso é uma limitação do parser do PHP.
- **Uso único e replay:** tokens CSRF e URLs assinadas podem ser reutilizados até expirar. Uso único exige armazenamento compartilhado com consumo atômico, que cabe à aplicação. Por isso o pacote não promete uso único nem proteção contra replay.
- **Verificação de `Origin` atrás de proxy:** atrás de um proxy que termina TLS, a URI da requisição pode chegar com `http`. Por isso a verificação é opcional e aceita `trustedOrigins`.
- **CORS:** controla o que scripts de navegador podem ler. Não autentica nem autoriza.
- **URLs assinadas são links de portador:** quem obtiver o link pode usá-lo até expirar.

## Temporários e ambiente

- Consumidores e arquivos SQLite temporários foram criados no diretório temporário do sistema e removidos pelos próprios scripts.
- Nenhum banco, instância ou worktree foi criado.
- Não verifiquei o proprietário NTFS dos arquivos criados e não observei anomalia de permissão.
