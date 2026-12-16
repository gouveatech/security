# PHP-LIB-005-FINAL — Homologação pública do GouveaTech Security

Data: 2026-12-16. A pendência externa da PHP-LIB-005 foi resolvida pelo cadastro
do pacote no Packagist. Esta missão validou a distribuição pública real.

## Versão homologada

- Pacote: `gouveatech/security`, versão `v0.1.0`.
- Commit de origem e de distribuição: `03b1fa97fb6dc588788d54a9c5d97d795dc11da4`.
- [Packagist](https://packagist.org/packages/gouveatech/security).
- [Release de prévia](https://github.com/gouveatech/security/releases/tag/v0.1.0).
- A API continua em prévia. Nenhum código da biblioteca foi alterado nesta
  homologação; não foi necessária uma versão PATCH. A tag existente foi preservada.

## Consumidor independente

Foi criado um projeto novo em `%TEMP%/gt-security-005-final-20261216/consumer`,
fora do checkout. `COMPOSER_HOME` e cache também foram isolados nessa pasta
temporária. O comando foi:

```sh
composer require gouveatech/security --no-interaction --prefer-dist
```

O único repositório configurado foi o Composer padrão
`https://repo.packagist.org`. Nenhum repositório path ou VCS foi configurado;
nenhum arquivo de biblioteca foi copiado do checkout para o consumidor.
O Composer baixou o ZIP público indicado pelo Packagist.

- O lock contém somente `gouveatech/security v0.1.0`; `packages-dev` está vazio.
- `vendor/composer/installed.json` confirma uma única dependência instalada,
  método `dist` e `dev-package-names` vazio. PHPUnit/PHPStan não estão no consumidor.
- Requisitos de runtime: PHP `^8.1` e `ext-hash`; ambos aprovados por
  `composer check-platform-reqs`. `ext-session` foi usada pelo adaptador de sessão.
- Reflection confirmou que todas as dez classes/interfaces da biblioteca foram
  carregadas pelo PSR-4 em `consumer/vendor/gouveatech/security/src/`.
- Os 23 arquivos distribuídos foram comparados byte a byte com os blobs Git do
  commit da release. Todos são idênticos, sem arquivos ausentes ou extras,
  respeitando o `export-ignore` da tag.

## Testes do consumidor

O verificador independente, sem framework de testes e com autoload exclusivo
do consumidor, passou em **101 verificações** com entradas fictícias.

| Recurso | Casos homologados |
|---|---|
| Tokens | Hexadecimal, URL-safe, ID opaco, tamanhos, renovação, limites inválidos e comparação positiva/negativa |
| Base64URL | Round trip binário, formatos inválidos e codificações não canônicas |
| Senhas | Hash, senha correta/incorreta, hash malformado, rehash de custo antigo, Argon2id e algoritmo inválido |
| Exceções | Falha nativa de hashing encapsulada com mensagem genérica e causa preservada; parâmetros inválidos recusados |
| CSRF | Vários formulários, rotação, validação sem consumo, entradas malformadas, token desconhecido e isolamento entre stores |
| CSRF/sessão | Sessão iniciada explicitamente, persistência após fechar/reabrir a sessão, expiração real de TTL, remoção de expirados, limite e invalidação |
| HMAC | SHA-256/384/512, concordância com a primitiva PHP, assinatura válida, mensagem/chave adulterada, formato inválido e chave curta |
| Headers/CSP | Perfil padrão, CSP estrita e personalizada, HSTS explícito, imutabilidade, substituição sem distinguir maiúsculas e rejeição CRLF/NUL |
| Cookies | Defaults, opções explícitas, SameSite=None com Secure, entradas inválidas e rejeição CRLF |

Não houve defeito identificado na biblioteca ou na distribuição.

## Documentação e qualidade

- Os dois READMEs agora apresentam a instalação oficial pelo Packagist sem
  condicionar seu uso a cadastro futuro. O aviso de prévia v0.1.0 foi mantido.
- Os dez blocos PHP dos READMEs foram executados com variáveis sintéticas e
  sessão explicitamente iniciada quando necessária, carregando a biblioteca do
  consumidor. Todos concluíram sem erros ou avisos.
- Os seis arquivos de `examples/` foram executados individualmente no checkout,
  como documentado, e também pela suíte principal.
- `composer validate --strict`: aprovado.
- `composer test`: **33 testes, 120 assertions**, aprovado em PHP 8.5.13 local.
- `composer analyse`: PHPStan nível máximo, nenhum erro.
- `composer audit --locked`: nenhum advisory, no checkout e no consumidor.
- GouveaTech Code Audit 1.1.0: zero achados no checkout e nos 23 arquivos
  distribuídos (incluídos explicitamente na auditoria de `vendor/`).
- Metadados da release e dos commits posteriores auditados sem achados de
  autoria. Identidade exclusiva Angelo Gouvea, sem coautoria de IA.

O Packagist emitiu um aviso de atualização da ferramenta Composer 2.9.5 durante
a instalação; os comandos terminaram com sucesso. A instalação global da
ferramenta não foi modificada nesta missão.

## CI e sincronização

- [CI da tag](https://github.com/gouveatech/security/actions/runs/49836976970):
  cinco jobs aprovados, PHP 8.1, 8.2, 8.3, 8.4 e 8.5.
- Commit documental de instalação oficial:
  `ec2e16357a37a7ff4e9ed9b8bf5856980b8d6a22`.
- [CI desse commit](https://github.com/gouveatech/security/actions/runs/49842437950):
  os mesmos cinco jobs aprovados, incluindo testes, análise e audit.
- A página pública do Packagist informa `This package is auto-updated.`.
- Após o push, os metadados de consumo em
  `https://repo.packagist.org/p2/gouveatech/security~dev.json` passaram
  automaticamente a apontar `dev-main` para `ec2e16357a37a7ff4e9ed9b8bf5856980b8d6a22`.
  Nenhuma atualização manual via API foi solicitada.
- A tag continuou em `03b1fa97fb6dc588788d54a9c5d97d795dc11da4`, versão normalizada
  `0.1.0.0`. A API resumida do site apresentou cache anterior na consulta;
  a referência nova foi confirmada na API usada pelo Composer.

## Evidências locais e preservação

Os artefatos descartáveis estão em `%TEMP%/gt-security-005-final-20261216/`:
`consumer/verify.php`, `consumer/consumer-results.json`, `distribution-results.json`,
`documentation-results.json` e snapshots públicos do Packagist.

- SHA-256 do verificador: `a1f7588672bdfe2769ce8247b066ad2c543ba36b77ad8def45451a3bb79d5774`.
- SHA-256 do manifesto de integridade: `c45e9cf5a155ee3ca0d58d30ca20992118d1e9aa3838958985f002c471802d6a`.
- Os proprietários NTFS verificados correspondem ao usuário executor;
  nenhuma divergência nem alteração de ACL/proprietário foi observada.
- Alterações versionadas desta missão: somente os dois READMEs e os relatórios
  PHP-LIB-005/PHP-LIB-005-FINAL. Código, tag e matriz CI foram preservados.
- Nenhum SaaS, banco de produção ou outro projeto foi modificado.
