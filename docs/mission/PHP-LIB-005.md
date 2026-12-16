# PHP-LIB-005 — GouveaTech Security

## Objetivo

Criar e homologar um toolkit PHP de segurança independente de framework, com
primitivas pequenas e zero dependências de terceiros em tempo de execução.

## Escopo entregue

- Tokens criptograficamente aleatórios, Base64URL e comparação segura.
- Hash de senha, verificação e indicação de rehash com APIs do PHP.
- Proteção CSRF com sessão nativa explícita e interface de armazenamento.
- HMAC SHA-2 e validação de assinaturas.
- Builders imutáveis de cabeçalhos HTTP e opções de cookies.
- README em inglês e português, exemplos executáveis e modelo de ameaças.
- Testes PHPUnit, PHPStan, validação Composer, auditoria de dependências e CI
  para PHP 8.1 a 8.5.

## Release inicial

O release inicial planejado é `v0.1.0`, em prévia pública. Não alterar nem
substituir tags preexistentes. Completar os resultados de testes, CI, Code
Audit, GitHub e Packagist no relatório final da missão.

## Evidências

Atualizar este registro ao final com os SHAs de commits, o resultado de cada
verificação, a situação da publicação no GitHub e Packagist e qualquer
impedimento externo.
