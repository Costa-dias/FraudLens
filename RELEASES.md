## Manutenção de dependências — 14/12/2026

FastAPI atualizado de 0.166.0 para 0.167.0 em `requirements.in` e no lockfile `requirements.txt`, por atualização automatizada. Manutenção do backend; não altera a versão funcional 1.5.1, os fluxos de análise ou o contrato da API.

## 1.5.1 — 07/11/2026

- Layout de tela inteira com superfícies de vidro e conteúdo centralizado.

## 1.5.0 — 07/11/2026

- Oferece o HUB após todos os resultados, inclusive baixo risco aparente.
- Destaca pontuações de risco a partir de 50, classificações de atenção e cobertura limitada.
- Não confunde confiança com risco; não envia URL analisada ao HUB.
- Conteúdo educativo não é um ranking de golpes em tempo real.

## 1.4.2 — 07/11/2026

- Aumenta a diferença de luminosidade entre fundo, painel de análise, controles e cartões.
- Preserva roxo nos destaques e vinho no convite ao HUB.

# Versão 1.4.1 — 07/11/2026

O Radar de Golpes aparece em uma faixa maior acima do cabeçalho, com tom vinho/vermelho, chamada externa e aviso de nova aba. O aviso não cobre o formulário e pode ser fechado. Painel de análise, cartões e histórico ganharam tonalidades distintas. Sem mudanças na API, histórico local ou regras de análise.

# Versão do produto

**Versão 1.4.0 · atualizado em 05/11/2026**

## Versão 1.4.0 — 05/11/2026 (branch de validação)

- Relatório visual explica domínio base provável, subdomínios, caminho e presença de parâmetros sem exibir valores sensíveis.
- Campo opcional compara localmente a marca alegada com o domínio; sinaliza quando ela aparece somente em subdomínio.
- Aviso de privacidade aparece antes da consulta e esclarece que a URL segue para a API e bases externas configuradas.
- Cada fonte mostra detecção, ausência de correspondência, ausência de registro, dado antigo ou indisponibilidade.
- Área recolhível traz endereços oficiais de simulação e explica a diferença entre consulta de reputação e teste de proteção no navegador/download.
- O endereço exibido oculta valores de parâmetros. O banner do Radar deixou de flutuar sobre o conteúdo; no celular e no desktop ele fica no fluxo da página.
- A moldura do app foi ajustada para desktop, tablet e PWA/celular, com largura adaptável, limites visuais e áreas seguras do aparelho.
- Não abre o destino nem consulta logs/certificados. A API informa os novos estados de `checks`; o contrato passa a 1.3.0. A comparação da marca continua local e não altera a pontuação.

Esta versão está em branch separada para validação e não substitui a produção até ser aprovada.

## Versão publicada anterior: 1.3.2 — 31/10/2026

## Marco atual

Evolução incremental da linha 1.x: cobertura e risco separados, resultado inconclusivo, sinais explicados, cancelamento e tratamento de indisponibilidade da API.

Esta numeração consolida o estado atual após revisão do código e do histórico. Não é uma alegação de que todas as versões intermediárias tenham sido publicadas formalmente. A identificação por calendário adicionada anteriormente foi substituída por versão do produto e data separadas.

## Evidências no histórico

- `6638ad510`
- `55afa8314`
- `355371c52`

Os marcos acima foram conferidos com os arquivos alterados e a implementação atual; quantidade de commits, versões de React/Vite e o campo genérico 0.0.0 não determinam a versão do produto.

## Política daqui em diante

- MAJOR: nova geração do produto, com reformulação substancial dos fluxos ou da arquitetura, ou incompatibilidades.
- MINOR: funcionalidades adicionais na mesma geração.
- PATCH: correções sem nova funcionalidade relevante.
- A versão do produto é independente do formato de backup, banco de dados e contrato da API. Este marco não modifica esses formatos.

Em cada publicação, manter alinhados `package.json`, o lockfile quando aplicável, a fonte usada pelo rodapé, este documento e o README. Atualizar a data somente quando houver publicação.

A fonte do rodapé é `src/release.ts`. Ela é incorporada ao build; uma aba antiga continua mostrando a versão do código carregado, sem consultar uma versão mais recente pela rede.

A API FastAPI mantém sua versão de contrato 1.2.0; o produto completo passa a 1.3.0. Não houve mudança do contrato nesta publicação.

## Manutenção 1.3.1 — 30/10/2026

Axios, CSS e backend FastAPI/Starlette/Pydantic atualizados com dependências Python fixadas.

Detalhes técnicos e validação em `docs/ATUALIZACOES_2026-10-30.md`.

## Manutenção 1.3.2 — 31/10/2026

Minimatch 10.2.6 → 11.0.1 apenas na cadeia de @typescript-eslint/typescript-estree. A versão 3.1.5 das ferramentas de lint permanece para preservar sua API. Veja docs/SECURITY_REVIEW_2026-10-31.md para validação e pendências.
