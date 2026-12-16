# PHP-LIB-005 — GouveaTech Security

> Atualização: o cadastro externo foi concluído. A homologação pública e o
> encerramento estão registrados em [PHP-LIB-005-FINAL.md](PHP-LIB-005-FINAL.md).
> A pendência abaixo descreve apenas o estado histórico da missão inicial.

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

## Publicação e homologação final — 2026-12-16

- Commit de implementação em `main`: `03b1fa97fb6dc588788d54a9c5d97d795dc11da4`.
- Tag anotada `v0.1.0`, apontando para o commit acima; nenhuma tag preexistente
  foi alterada.
- GitHub Release pública em modo prévia:
  <https://github.com/gouveatech/security/releases/tag/v0.1.0>.
- `composer check`: aprovado; `composer validate --strict`, 33 testes (120
  assertions) e PHPStan nível máximo sem erros.
- `composer audit --locked`: nenhum advisory encontrado.
- O workflow `Tests` passou nos cinco jobs PHP 8.1, 8.2, 8.3, 8.4 e 8.5;
  execução GitHub Actions `49836509524`.
- GouveaTech Code Audit: zero achados; auditoria de metadados Git: zero
  achados. O commit usa somente a identidade Angelo Gouvea.
- A instalação `--no-dev` local removeu as 27 dependências de desenvolvimento
  e não instalou dependências de runtime. Isso não substitui a homologação de
  um consumidor público.
- **Packagist pendente:** `https://repo.packagist.org/p2/gouveatech/security.json`
  retornou HTTP 404 depois da publicação no GitHub. Não há credencial
  Packagist configurada no `auth.json` do Composer nem no ambiente. O endpoint
  oficial de cadastro exige o token principal da conta. Portanto, ainda não foi
  possível instalar por Packagist nem executar os testes num consumidor limpo.
- Nenhum banco de produção, SaaS ou projeto comercial foi usado ou alterado.

## Evidências

O registro acima distingue a publicação concluída no GitHub da indexação
pendente no Packagist. Após cadastrar o repositório Packagist, concluir a
instalação pública limpa, confirmar o commit distribuído e verificar a
sincronização automática.
